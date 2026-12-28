#include <atomic>
#include <csignal>
#include <poll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include "fatigue.hpp"
#include "test.hpp"

using namespace fatigue;

static const size_t PAGE = 4096;

#ifdef __x86_64__
extern "C" uint64_t hookTarget(uint64_t);
extern "C" const uint8_t hookSite[], hookCall[], hookEnd[];
// Returns 3x + 9. The site has several instructions, so that threads are often stopped between them
asm(R"(
    .text
    .globl hookTarget, hookSite, hookCall, hookEnd
hookTarget:
    push %rbx
    mov %rdi, %rbx
hookSite:
    lea (%rbx,%rbx,2), %rax
    add $1, %rax
    add $2, %rax
    add $3, %rax
    add $1, %rax
hookCall:
    call hookPart
    nop
    nop
    nop
hookEnd:
    pop %rbx
    ret
hookPart:
    add $2, %rax
    pause
    ret
)");

/** Threads that run the code all the time, and others that wait in different ways */
struct HookChild {
    struct Shared { std::atomic<long> loops, wrong, interrupted, waits, count, signals; std::atomic<uintptr_t> stacks[6]; };
    Shared* shared;
    pid_t pid;
    int input[2];
    inline static Shared* s_shared = nullptr;

    /** @param mainWait What the first thread does, that is the one that has to do the syscall */
    explicit HookChild(int mainWait)
    {
        shared = static_cast<Shared*>(mmap(nullptr, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
        CHECK(pipe(input) == 0);
        pid = fork();
        if (pid == 0) {
            alarm(60);
            prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);
            s_shared = shared;
            signal(SIGUSR2, [](int) { s_shared->signals++; });
            for (int i = 0; i < 6; i++) std::thread([this, i] {
                shared->stacks[i] = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
                for (uint64_t x = i;; x++) {
                    if (hookTarget(x) != x * 3 + 9) shared->wrong++;
                    if (x % 1000 == 0) shared->loops++;
                }
            }).detach();
            for (;;) {
                timespec time{0, 2000000}, left{};
                char byte;
                sigset_t none;
                sigemptyset(&none);
                pollfd poll{input[0], POLLIN, 0};
                if (mainWait == 0 && read(input[0], &byte, 1) != 1) shared->interrupted++;
                if (mainWait == 1 && nanosleep(&time, &left) != 0) shared->interrupted++;
                if (mainWait == 2 && ppoll(&poll, 1, &time, &none) != 0) shared->interrupted++;
                if (mainWait == 3 && hookTarget(1) != 12) shared->wrong++;
                shared->waits++;
            }
        }
        while (shared->loops < 100) usleep(100);
    }

    /** Only search the stacks for return addresses, because AddressSanitizer adds a lot of other memory */
    std::function<bool(const proc::Map&)> stacks() const
    {
        return [this](const proc::Map& map) {
            return map.name == "[stack]" || std::ranges::any_of(shared->stacks, [&](uintptr_t address) { return map.contains(address); });
        };
    }

    bool isAlive() const { return waitpid(pid, nullptr, WNOHANG) == 0; }

    bool isRunning() const
    {
        const long before = shared->loops;
        for (int i = 0; i < 1000 && shared->loops < before + 10; i++) usleep(1000);
        return shared->loops >= before + 10;
    }

    ~HookChild()
    {
        proc::detach(pid); // if a test failed, or we would wait forever
        kill(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
        close(input[0]);
        close(input[1]);
        munmap(shared, PAGE);
    }
};

/** Count in shared memory, and then do what the original code does */
static std::vector<uint8_t> countingCode(const std::atomic<long>* counter)
{
    std::vector<uint8_t> code{0x50, 0x48, 0xB8}; // push rax; mov rax, counter
    const auto address = reinterpret_cast<uint64_t>(counter);
    code.insert(code.end(), reinterpret_cast<const uint8_t*>(&address), reinterpret_cast<const uint8_t*>(&address) + 8);
    code.insert(code.end(), {0xF0, 0x48, 0xFF, 0x00, 0x58}); // lock inc qword [rax]; pop rax
    code.insert(code.end(), hookSite, hookCall);
    return code;
}

TEST(hooks_in_running_code)
{
    for (int mainWait = 0; mainWait < 4; mainWait++) {
        HookChild child(mainWait);
        const auto site = reinterpret_cast<uintptr_t>(hookSite);
        const Region region(child.pid, site, site + (hookCall - hookSite), "site");
        const std::vector<uint8_t> original(hookSite, hookCall);
        for (int i = 0; i < 40; i++) {
            CHECK(proc::attach(child.pid));
            if (mainWait == 3) kill(child.pid, SIGUSR2); // arrives while everything is stopped
            const auto hook = hook::plan(child.pid, site, original.size(), countingCode(&child.shared->count));
            hook::clearSite(child.pid, hook, child.stacks());
            hook::install(child.pid, hook);
            CHECK(region.write(0, hook.jump.data(), hook.jump.size()) == ssize_t(hook.jump.size()));
            const long before = child.shared->count;
            CHECK(proc::detach(child.pid));
            for (int wait = 0; wait < 5000 && child.shared->count < before + 1000; wait++) usleep(100);
            CHECK(child.shared->count >= before + 1000);

            CHECK(proc::attach(child.pid));
            CHECK(region.write(0, original.data(), original.size()) == ssize_t(original.size()));
            CHECK(proc::detach(child.pid));
            if (i % 10 == 0) {
                // Threads can still be in the hook, and it can take a while until they run again
                long after = -1;
                for (int wait = 0; wait < 100 && child.shared->count != after; wait++) {
                    after = child.shared->count;
                    usleep(20000);
                }
                CHECK(child.isRunning());
                CHECK(child.shared->count == after);
            }
            if (!child.isAlive()) break;
        }
        CHECK(child.isAlive());
        CHECK(child.isRunning());
        CHECK(child.shared->wrong == 0);
        CHECK(child.shared->interrupted == 0);
        for (int wait = 0; mainWait == 3 && wait < 5000 && child.shared->signals < 40; wait++) usleep(1000);
        CHECK(child.shared->signals == (mainWait == 3 ? 40 : 0));
        if (mainWait == 0) {
            CHECK(child.shared->waits == 0);
            CHECK(write(child.input[1], "x", 1) == 1);
            for (int i = 0; i < 1000 && child.shared->waits == 0; i++) usleep(1000);
        }
        CHECK(child.shared->waits > 0);
    }
}

TEST(hooks_can_be_uninstalled_before_running)
{
    HookChild child(0);
    CHECK(proc::attach(child.pid));
    auto isMapped = [&](uintptr_t address) { return std::ranges::any_of(proc::getMaps(child.pid), [&](auto& map) { return map.contains(address); }); };
    std::vector<hook::Hook> hooks;
    for (int i = 0; i < 3; i++) {
        hooks.push_back(hook::plan(child.pid, reinterpret_cast<uintptr_t>(hookSite), 5, std::vector<uint8_t>(5000, 0x90), hooks));
        CHECK(!isMapped(hooks.back().address));
        for (int j = 0; j < i; j++) CHECK(hooks[j].address != hooks[i].address);
    }
    for (auto& hook : hooks) {
        hook::install(child.pid, hook);
        CHECK(isMapped(hook.address) && isMapped(hook.address + 5000));
        CHECK_THROWS(std::runtime_error, hook::install(child.pid, hook)); // it is in use now
    }
    for (auto& hook : hooks) {
        hook::uninstall(child.pid, hook);
        CHECK(!isMapped(hook.address));
    }
    CHECK(proc::detach(child.pid));
    CHECK(child.isRunning());
    CHECK(child.shared->interrupted == 0 && child.shared->wrong == 0);
}

TEST(hooks_that_something_returns_to_are_refused)
{
    HookChild child(0);
    CHECK(proc::attach(child.pid));
    // The call is not the last instruction that would be replaced
    const auto site = reinterpret_cast<uintptr_t>(hookCall);
    const auto hook = hook::plan(child.pid, site, hookEnd - hookCall, {0x90});
    CHECK_THROWS(std::runtime_error, hook::clearSite(child.pid, hook, child.stacks()));
#ifndef __SANITIZE_ADDRESS__ // it takes too long
    CHECK_THROWS(std::runtime_error, hook::clearSite(child.pid, hook));
#endif
    CHECK(proc::detach(child.pid));
    CHECK(child.isRunning());
    CHECK(child.shared->wrong == 0);
}

TEST(hooks_survive_if_we_exit_without_detaching)
{
    for (int i = 0; i < 10; i++) {
        HookChild child(3); // the thread that does the syscall also runs the code
        const auto site = reinterpret_cast<uintptr_t>(hookSite);
        const pid_t tracer = fork();
        if (tracer == 0) {
            try {
                if (!proc::attach(child.pid)) _exit(1);
                const auto hook = hook::plan(child.pid, site, hookCall - hookSite, countingCode(&child.shared->count));
                hook::clearSite(child.pid, hook, child.stacks());
                hook::install(child.pid, hook);
                _exit(Region(child.pid, site, site + hook.jump.size(), "site").write(0, hook.jump.data(), hook.jump.size()) > 0 ? 0 : 1);
            } catch (const std::exception&) {
                _exit(2);
            }
        }
        int status = -1;
        waitpid(tracer, &status, 0);
        CHECK(status == 0);
        CHECK(kill(child.pid, SIGUSR2) == 0);
        CHECK(child.isRunning());
        CHECK(child.isAlive());
        for (int wait = 0; wait < 5000 && (child.shared->signals == 0 || child.shared->count == 0); wait++) usleep(1000);
        CHECK(child.shared->signals > 0);
        CHECK(child.shared->count > 0);
        CHECK(child.shared->wrong == 0);
    }
}

TEST(hooks_keep_a_stopped_process_stopped)
{
    HookChild child(1);
    kill(child.pid, SIGSTOP);
    usleep(20000);
    CHECK(proc::attach(child.pid));
    const auto hook = hook::plan(child.pid, reinterpret_cast<uintptr_t>(hookSite), hookCall - hookSite, countingCode(&child.shared->count));
    hook::clearSite(child.pid, hook, child.stacks());
    hook::install(child.pid, hook);
    CHECK(proc::detach(child.pid));
    usleep(20000);
    const long before = child.shared->loops;
    usleep(50000);
    CHECK(child.shared->loops == before);
    kill(child.pid, SIGCONT);
    CHECK(child.isRunning());
    CHECK(child.shared->wrong == 0);
}
#endif

int main()
{
    log::setLogLevel(log::LogLevel::Quiet);
    return test::runAll();
}
