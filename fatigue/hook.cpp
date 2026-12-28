#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <elf.h>
#include <format>
#include <stdexcept>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include "hook.hpp"
#include "scan.hpp"

namespace fatigue::hook {
    // Windows programs expect memory to start at a multiple of this, so stay out of the way
    static constexpr uintptr_t GRANULARITY = 0x10000;
    // A jump can reach 2 GB
    static constexpr uintptr_t MAX_DISTANCE = 0x7FF00000;

    size_t Hook::size() const
    {
        const size_t pageSize = sysconf(_SC_PAGESIZE);
        return (code.size() + pageSize - 1) / pageSize * pageSize;
    }

    static std::vector<uint8_t> makeJump(uintptr_t from, uintptr_t to)
    {
        const int64_t distance = static_cast<int64_t>(to - (from + JUMP_SIZE));
        if (distance != static_cast<int32_t>(distance)) throw std::runtime_error("The hook is too far away");
        const int32_t relative = distance;
        std::vector<uint8_t> jump(JUMP_SIZE, 0xE9);
        memcpy(jump.data() + 1, &relative, sizeof(relative));
        return jump;
    }

    Hook plan(pid_t pid, uintptr_t site, size_t length, const std::vector<uint8_t>& code, const std::vector<Hook>& others)
    {
        if (length < JUMP_SIZE) throw std::runtime_error(std::format("A hook has to replace at least {} bytes", JUMP_SIZE));
        if (code.empty() || code.size() > MAX_CODE_SIZE) throw std::runtime_error("The code of a hook is empty or too long");

        Hook hook;
        hook.site = site;
        hook.code = code;
        hook.code.resize(code.size() + JUMP_SIZE);

        struct Range { uintptr_t start, end; };
        std::vector<Range> used{{0, 0x100000}, {0x7FFFFFFF0000, UINTPTR_MAX}};
        for (auto& map : proc::getMaps(pid)) {
            // These can grow
            const uintptr_t before = map.name.starts_with("[stack") ? 256 << 20 : GRANULARITY;
            const uintptr_t after = map.name == "[heap]" ? 256 << 20 : GRANULARITY;
            used.push_back({map.start - std::min<uintptr_t>(map.start, before), map.end > UINTPTR_MAX - after ? UINTPTR_MAX : map.end + after});
        }
        for (auto& other : others) used.push_back({other.address, other.address + other.size()});
        std::ranges::sort(used, {}, &Range::start);

        // The closest place that is free
        auto distance = [&](uintptr_t address) { return address > site ? address + hook.size() - site : site - address; };
        uintptr_t freeStart = 0;
        for (auto& range : used) {
            const uintptr_t first = (freeStart + GRANULARITY - 1) / GRANULARITY * GRANULARITY;
            if (range.start >= first + hook.size()) {
                const uintptr_t last = (range.start - hook.size()) / GRANULARITY * GRANULARITY;
                for (const uintptr_t address : {first, last}) {
                    if (!hook.address || distance(address) < distance(hook.address)) hook.address = address;
                }
            }
            freeStart = std::max(freeStart, range.end);
        }
        if (!hook.address || distance(hook.address) > MAX_DISTANCE) throw std::runtime_error("There is no free memory close enough for a hook");

        const auto back = makeJump(hook.address + code.size(), site + length);
        std::copy(back.begin(), back.end(), hook.code.begin() + code.size());
        hook.jump = makeJump(site, hook.address);
        hook.jump.resize(length, 0x90); // nop, but nothing gets there
        return hook;
    }

#ifdef __x86_64__
    static constexpr uint64_t CODE_SEGMENT_64 = 0x33;

    [[noreturn]] static void fail(const std::string& what)
    {
        throw std::runtime_error(std::format("{}: {}", what, strerror(errno)));
    }

    /**
     * Run one instruction of a stopped thread
     * @param signal Give this to the thread first, if not 0
     * @return The signal that it stopped for, SIGTRAP if there is nothing special
     */
    static int step(pid_t tid, int signal)
    {
        if (ptrace(PTRACE_SINGLESTEP, tid, 0, signal) != 0) fail("Could not run a thread");
        int status = 0;
        while (waitpid(tid, &status, __WALL) < 0) if (errno != EINTR) fail("Could not wait for a thread");
        if (!WIFSTOPPED(status)) throw std::runtime_error("A thread of the process exited");
        return WSTOPSIG(status);
    }

    /**
     * Return to the same kind of stop as after attaching, without running anything. This is needed after a step, because
     * the kernel doesn't end single-stepping if we exit without detaching. The next signal would kill the process then
     */
    static void settle(pid_t tid, int signal = 0)
    {
        if (ptrace(PTRACE_INTERRUPT, tid, 0, 0) != 0) fail("Could not stop a thread");
        while (true) {
            if (ptrace(PTRACE_CONT, tid, 0, signal) != 0) fail("Could not run a thread");
            int status = 0;
            while (waitpid(tid, &status, __WALL) < 0) if (errno != EINTR) fail("Could not wait for a thread");
            if (!WIFSTOPPED(status)) throw std::runtime_error("A thread of the process exited");
            if (status >> 16 == PTRACE_EVENT_STOP) return;
            signal = WSTOPSIG(status); // it was about to receive this
        }
    }

    static user_regs_struct getRegisters(pid_t tid)
    {
        user_regs_struct registers;
        if (ptrace(PTRACE_GETREGS, tid, 0, &registers) != 0) fail("Could not read the registers of a thread");
        return registers;
    }

    /** Makes the signals of a stopped thread wait, until this is destroyed or restored */
    class SignalBlock {
        pid_t m_tid;
        uint64_t m_original{0};
        bool m_isBlocked{false};
    public:
        explicit SignalBlock(pid_t tid) : m_tid(tid)
        {
            // Not the ones that instructions cause, the kernel would remove the handler for those. Stepping causes SIGTRAP
            uint64_t mask = ~uint64_t(0);
            for (const int signal : {SIGTRAP, SIGSEGV, SIGBUS, SIGFPE, SIGILL}) mask &= ~(uint64_t(1) << (signal - 1));
            if (ptrace(PTRACE_GETSIGMASK, tid, sizeof(m_original), &m_original) != 0) fail("Could not read the signals of a thread");
            if (ptrace(PTRACE_SETSIGMASK, tid, sizeof(mask), &mask) != 0) fail("Could not block the signals of a thread");
            m_isBlocked = true;
        }
        SignalBlock(const SignalBlock&) = delete;
        SignalBlock& operator=(const SignalBlock&) = delete;
        ~SignalBlock() { restore(); }

        bool restore()
        {
            if (!m_isBlocked) return true;
            m_isBlocked = false;
            return ptrace(PTRACE_SETSIGMASK, m_tid, sizeof(m_original), &m_original) == 0;
        }
    };

    /** Find a syscall instruction. In Wine it has to be one from Linux code, others can be intercepted */
    static uintptr_t findSyscall(pid_t pid)
    {
        std::vector<proc::Map> maps = proc::getMaps(pid, [](proc::Map& map) {
            return map.isRead() && map.isExec() && (map.name == "[vdso]" || map.name.contains("/libc.so") || map.name.contains("/libc-") || map.name.contains("/ld-"));
        });
        const proc::Map program = proc::findMainMap(pid); // for static programs
        for (auto& map : proc::getMaps(pid)) if (map.isExec() && map.isFile() && map.name == program.name) maps.push_back(map);
        std::ranges::stable_sort(maps, {}, [](auto& map) { return !map.name.contains("/libc"); });
        for (auto& map : maps) {
            const auto found = map.find("0F 05", true);
            if (!found.empty()) return map.start + found.front();
        }
        throw std::runtime_error("Could not find a syscall instruction in the process");
    }

    /** Make a stopped process do a syscall, and return the result or a negative error */
    static int64_t callRemote(pid_t pid, uint64_t number, const std::vector<uint64_t>& args)
    {
        const uintptr_t instruction = findSyscall(pid);
        pid_t tid = 0;
        user_regs_struct original{};
        for (const pid_t thread : proc::getAttachedThreads(pid)) {
            original = getRegisters(thread);
            tid = thread;
            if (original.cs == CODE_SEGMENT_64) break;
        }
        if (tid == 0) throw std::runtime_error("The process is not attached");
        if (original.cs != CODE_SEGMENT_64) throw std::runtime_error("Hooks are only possible in 64-bit programs");

        SignalBlock block(tid);
        user_regs_struct registers = original;
        registers.rip = instruction;
        registers.rax = number;
        registers.orig_rax = -1; // it might be in a syscall, that must not be restarted yet
        uint64_t* const targets[] = {
            reinterpret_cast<uint64_t*>(&registers.rdi), reinterpret_cast<uint64_t*>(&registers.rsi), reinterpret_cast<uint64_t*>(&registers.rdx),
            reinterpret_cast<uint64_t*>(&registers.r10), reinterpret_cast<uint64_t*>(&registers.r8), reinterpret_cast<uint64_t*>(&registers.r9),
        };
        for (size_t i = 0; i < args.size(); i++) *targets[i] = args[i];

        int64_t result = -EINTR;
        bool isDone = false, isStopRequested = false;
        std::string error;
        try {
            if (ptrace(PTRACE_SETREGS, tid, 0, &registers) != 0) fail("Could not change the registers of a thread");
            for (int i = 0; i < 10 && !isDone; i++) {
                const int signal = step(tid, 0);
                const auto now = getRegisters(tid);
                if (signal == SIGSTOP) isStopRequested = true; // can't be blocked, so send it again later
                isDone = signal == SIGTRAP && now.rip == instruction + 2;
                if (isDone) result = now.rax;
                else if (now.rip != instruction) break; // intercepted
            }
            settle(tid);
        } catch (const std::runtime_error& e) {
            error = e.what();
        }

        // Always, whatever happened. Then a syscall that was interrupted is restarted by the kernel, as usual
        const bool isRestored = ptrace(PTRACE_SETREGS, tid, 0, &original) == 0;
        if (!block.restore() || !isRestored)
            throw std::runtime_error("Could not restore a thread, the process may be unstable");
        if (isStopRequested) kill(pid, SIGSTOP);
        if (!error.empty()) throw std::runtime_error(error);
        if (!isDone) throw std::runtime_error("The process didn't allow a syscall");
        return result;
    }

    void clearSite(pid_t pid, const Hook& hook, const std::function<bool(const proc::Map&)>& filter)
    {
        const uintptr_t end = hook.site + hook.jump.size();
        // At the start is fine, then it runs the jump
        auto isInside = [&](uintptr_t address) { return address > hook.site && address < end; };

        for (const pid_t tid : proc::getAttachedThreads(pid)) {
            if (!isInside(getRegisters(tid).rip)) continue;
            // A handler would return to the same place later
            const SignalBlock block(tid);
            int signal = 0;
            for (int steps = 0; steps < 1000 && isInside(getRegisters(tid).rip); steps++) {
                const int stopped = step(tid, signal);
                signal = stopped == SIGTRAP ? 0 : stopped;
            }
            settle(tid, signal);
            if (isInside(getRegisters(tid).rip)) throw std::runtime_error(std::format("Thread {} doesn't leave the code at {:#x}", tid, hook.site));
        }

        // Return addresses. The stack of a thread in Wine isn't always where its registers say, so search everywhere
        scan::Query query;
        query.type = value::Type::UInt64;
        query.align = sizeof(uint64_t);
        query.min = value::toBytes(*query.type, std::to_string(hook.site + 1));
        query.max = value::toBytes(*query.type, std::to_string(end - 1));
        const auto found = scan::Scanner(pid, filter).scan(query, 1);
        if (found.count > 0) {
            throw std::runtime_error(std::format(
                "Something can return to the middle of the code at {:#x} (from {:#x}). If a call is replaced, it has to be the last instruction. "
                "Otherwise, try again", hook.site, found.addresses.front()));
        }
    }

    void install(pid_t pid, const Hook& hook)
    {
        // Executable to run it, and writable so that it can have variables
        const int64_t result = callRemote(pid, SYS_mmap, {
            hook.address, hook.size(), PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, uint64_t(-1), 0,
        });
        if (result < 0 && result > -4096) throw std::runtime_error(std::format("The process could not create memory for a hook: {}", strerror(-result)));
        if (static_cast<uintptr_t>(result) != hook.address) {
            callRemote(pid, SYS_munmap, {static_cast<uint64_t>(result), hook.size()}); // Linux before 4.17 chooses another place
            throw std::runtime_error("The process could not create memory for a hook at the right place");
        }

        std::vector<uint8_t> written(hook.code.size());
        const Region region(pid, hook.address, hook.address + hook.size(), "hook");
        try {
            if (region.write(0, hook.code.data(), hook.code.size()) != static_cast<ssize_t>(hook.code.size())
                || region.read(0, written.data(), written.size()) != static_cast<ssize_t>(written.size()) || written != hook.code)
                throw std::runtime_error("Could not write the code of a hook");
        } catch (...) {
            uninstall(pid, hook);
            throw;
        }
    }

    void uninstall(pid_t pid, const Hook& hook)
    {
        if (callRemote(pid, SYS_munmap, {hook.address, hook.size()}) != 0) throw std::runtime_error("Could not free the memory of a hook");
    }
#else
    void clearSite(pid_t, const Hook&, const std::function<bool(const proc::Map&)>&) { throw std::runtime_error("Hooks are only possible on x86-64"); }
    void install(pid_t, const Hook&) { throw std::runtime_error("Hooks are only possible on x86-64"); }
    void uninstall(pid_t, const Hook&) { throw std::runtime_error("Hooks are only possible on x86-64"); }
#endif
} // namespace fatigue::hook
