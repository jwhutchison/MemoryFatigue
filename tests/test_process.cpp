#include <random>
#include <atomic>
#include <csignal>
#include <elf.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include "fatigue.hpp"
#include "test.hpp"

using namespace fatigue;
using mem::AccessMethod;

static const size_t PAGE = 4096;

/** Shared layout: page 0 is data (rw), page 1 is code (r-x), page 2 is unmapped, page 3 is data */
class Child {
public:
    uint8_t* memory;
    pid_t pid;

    Child(std::function<void(uint8_t*)> fill = nullptr)
    {
        memory = static_cast<uint8_t*>(mmap(nullptr, PAGE * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        for (size_t i = 0; i < PAGE * 4; i++) memory[i] = 0x11;
        if (fill) fill(memory);

        int ready[2];
        if (pipe(ready) != 0) throw std::runtime_error("pipe");
        pid = fork();
        if (pid == 0) {
            alarm(60); // never outlive a crashed test
            mprotect(memory + PAGE, PAGE, PROT_READ | PROT_EXEC);
            munmap(memory + PAGE * 2, PAGE);
            if (write(ready[1], "x", 1) != 1) _exit(1);
            for (;;) pause();
        }
        char byte;
        if (::read(ready[0], &byte, 1) != 1) throw std::runtime_error("child failed");
        close(ready[0]);
        close(ready[1]);
        CHECK(proc::attach(pid));
    }

    ~Child()
    {
        kill(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
        munmap(memory, PAGE * 4);
    }

    Region region(size_t start, size_t size, AccessMethod method = AccessMethod::IO) const
    {
        Region region(pid, reinterpret_cast<uintptr_t>(memory) + start, reinterpret_cast<uintptr_t>(memory) + start + size, "test");
        region.method = method;
        return region;
    }

    proc::Map map() const
    {
        uintptr_t start = reinterpret_cast<uintptr_t>(memory);
        return proc::Map(pid, start, start + PAGE, "rw-p", 0, "", 0, "test");
    }
};

static const AccessMethod METHODS[] = {AccessMethod::SYS, AccessMethod::IO, AccessMethod::PTRACE};

TEST(every_method_writes_only_the_requested_bytes)
{
    for (auto method : METHODS) {
        for (size_t page : {0, 1}) { // data, code
            Child child;
            Region region = child.region(PAGE * page, PAGE, method);
            // All alignments and sizes around a word, at both ends and in the middle of the page
            for (size_t size = 1; size <= 17; size++) {
                for (size_t offset : {size_t(0), size_t(101), size_t(104), PAGE - size}) {
                    std::vector<uint8_t> before(PAGE), after(PAGE), patch(size, 0xE0 + size);
                    CHECK(region.read(0, before.data(), PAGE) == ssize_t(PAGE));
                    CHECK(region.write(offset, patch.data(), size) == ssize_t(size));
                    CHECK(region.read(0, after.data(), PAGE) == ssize_t(PAGE));
                    std::copy(patch.begin(), patch.end(), before.begin() + offset);
                    CHECK(before == after);
                }
            }
        }
    }
}

TEST(every_method_reads_only_the_requested_bytes)
{
    Child child([](uint8_t* memory) { for (int i = 0; i < 64; i++) memory[i] = i; });
    for (auto method : METHODS) {
        for (size_t size = 1; size <= 17; size++) {
            std::vector<uint8_t> buffer(size + 8, 0xFF);
            CHECK(child.region(0, PAGE, method).read(3, buffer.data(), size) == ssize_t(size));
            for (size_t i = 0; i < buffer.size(); i++) CHECK(buffer[i] == (i < size ? i + 3 : 0xFF));
        }
    }
}

TEST(partial_reads_are_reported)
{
    Child child;
    std::vector<uint8_t> buffer(64);
    for (auto method : METHODS) {
        CHECK(child.region(PAGE, PAGE * 3, method).read(PAGE - 16, buffer.data(), 64) == 16);
        CHECK_THROWS(std::runtime_error, child.region(PAGE * 2, PAGE, method).read(0, buffer.data(), 64));
    }
}

TEST(bounds_are_enforced)
{
    Child child;
    Region region = child.region(0, PAGE);
    uint8_t byte = 0;
    CHECK_THROWS(std::out_of_range, region.read(-1, &byte, 1));
    CHECK_THROWS(std::out_of_range, region.read(PAGE, &byte, 1));
    CHECK_THROWS(std::out_of_range, region.write(PAGE, &byte, 1));
    CHECK_THROWS(std::out_of_range, region.read(1, &byte, SIZE_MAX));
    CHECK(region.read(PAGE - 1, &byte, 1) == 1);
}

TEST(find_skips_unreadable_pages)
{
    Child child([](uint8_t* memory) { memory[10] = 0xAA; memory[PAGE * 3 + 20] = 0xAA; });
    for (auto method : METHODS) {
        CHECK(child.region(0, PAGE * 4, method).find("AA 11") == std::vector<uintptr_t>{10, PAGE * 3 + 20});
    }
    CHECK_THROWS(std::runtime_error, child.region(PAGE * 2, PAGE).find("AA"));
}

TEST(find_across_chunks)
{
    // Regions are searched 16 MiB at a time
    const size_t chunk = 16 * 1024 * 1024;
    std::vector<uint8_t> big(chunk * 2 + 100, 0);
    std::vector<uintptr_t> expected{5, chunk - 2, chunk * 2 - 3, big.size() - 4};
    for (auto at : expected) { big[at] = 0xAA; big[at + 1] = 0xBB; big[at + 2] = 0xCC; big[at + 3] = 0xDD; }
    uintptr_t start = reinterpret_cast<uintptr_t>(big.data());
    CHECK(Region(getpid(), start, start + big.size()).find("AA BB CC DD") == expected);
}

TEST(patch_apply_and_restore)
{
    Child child([](uint8_t* memory) { memory[PAGE + 50] = 0xAA; memory[PAGE + 51] = 0xBB; });
    Region code = child.region(PAGE, PAGE);
    Patch patch(code, "AA BB", 1, "90");
    uint8_t byte = 0;
    CHECK(patch.isValid());
    CHECK(patch.apply() && code.read(51, &byte) == 1 && byte == 0x90);
    CHECK(patch.restore() && code.read(51, &byte) == 1 && byte == 0xBB);
}

TEST(patch_can_be_displayed_at_the_edges)
{
    Child child;
    Region code = child.region(PAGE, PAGE);
    for (uintptr_t address : {uintptr_t(0), uintptr_t(PAGE - 1)}) {
        Patch patch(code, address, "90");
        CHECK(patch.dump().contains("--"));
        CHECK(patch.apply());
    }
}

TEST(patch_offset_function_sees_the_found_address)
{
    Child child([](uint8_t* memory) { memory[100] = 0xAA; });
    std::vector<uintptr_t> seen;
    Patch patch(child.region(0, PAGE), "AA", [&](Patch const& p) { seen.push_back(p.address()); return 1; }, "90");
    CHECK(patch.patchAddress() == 101);
    for (auto address : seen) CHECK(address == 100);
}

TEST(attach_rejects_invalid_pids)
{
    CHECK(!proc::attach(0));
    CHECK(!proc::attach(-1));
    CHECK(!proc::detach(0));
}

/** A process with several threads that all keep counting */
class Counter {
public:
    static const int THREADS = 8;
    struct Shared { std::atomic<long> loops, signals; };
    Shared* shared;
    pid_t pid;

    Counter(bool spawning = false)
    {
        shared = static_cast<Shared*>(mmap(nullptr, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
        s_shared = shared;
        pid = fork();
        if (pid == 0) {
            alarm(60);
            prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);
            signal(SIGUSR1, [](int) { s_shared->signals++; });
            auto loop = [this] { while (true) { shared->loops++; usleep(50); } };
            for (int i = 0; i < THREADS; i++) std::thread(loop).detach();
            // Threads that come and go while we are attaching
            if (spawning) while (true) std::thread([this] { shared->loops++; usleep(200); }).detach();
            loop();
        }
        while (shared->loops < 100) usleep(100);
    }

    ~Counter()
    {
        kill(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
        munmap(shared, PAGE);
    }

    bool isRunning() const
    {
        long before = shared->loops;
        usleep(20000);
        return shared->loops != before;
    }

private:
    inline static Shared* s_shared = nullptr;
};

TEST(attach_stops_every_thread)
{
    for (bool spawning : {false, true}) {
        for (int i = 0; i < 5; i++) {
            Counter counter(spawning);
            CHECK(counter.isRunning());
            CHECK(proc::attach(counter.pid));
            CHECK(!counter.isRunning());
            CHECK(proc::detach(counter.pid));
            CHECK(counter.isRunning());
            CHECK(!proc::detach(counter.pid));
        }
    }
}

TEST(scan_runs_while_the_process_does)
{
    Counter counter;
    CHECK(proc::attach(counter.pid));
    // Only the shared memory, because AddressSanitizer adds a lot to scan
    const auto shared = reinterpret_cast<uintptr_t>(counter.shared);
    scan::Scanner scanner(counter.pid, [&](const proc::Map& map) { return map.contains(shared); });
    CHECK(scanner.maps().size() == 1);
    CHECK(proc::detach(counter.pid));
    const long before = counter.shared->loops;
    int scans = 0, found = 0;
    for (; scans < 20 || (counter.shared->loops == before && scans < 2000); scans++) {
        found += scanner.scan(scan::Query::parse("int32:0..1"), 10).count > 0;
        usleep(1000);
    }
    CHECK(found == scans);
    CHECK(counter.isRunning());
    CHECK(counter.shared->loops > before);
}

TEST(scan_finds_everything_exactly_once)
{
    // Larger than a few chunks (4 MiB), with a hole, and matches around every edge
    const size_t chunk = 4 * 1024 * 1024, size = chunk * 3 + PAGE * 5, hole = chunk + PAGE * 7;
    auto* memory = static_cast<uint8_t*>(mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    memset(memory, 1, size);
    const uint64_t value = 0x1122334455667788;
    std::vector<uintptr_t> expected;
    for (size_t at : {size_t(0), chunk - 8, chunk, hole - 8, hole + PAGE, chunk * 2 - 3, chunk * 3 - 7, chunk * 3 + 16, size - 8}) {
        memcpy(memory + at, &value, 8);
        expected.push_back(reinterpret_cast<uintptr_t>(memory) + at);
    }
    munmap(memory + hole, PAGE);

    pid_t pid = fork();
    if (pid == 0) { alarm(60); for (;;) pause(); }
    CHECK(proc::attach(pid));
    scan::Scanner scanner(pid, [&](const proc::Map& map) {
        return map.end > uintptr_t(memory) && map.start < uintptr_t(memory) + size;
    });
    CHECK(scanner.maps().size() == 2); // before and after the hole
    auto inMemory = [&](scan::Query query) {
        auto found = scanner.scan(query, 1000).addresses;
        std::erase_if(found, [&](uintptr_t at) { return at < uintptr_t(memory) || at >= uintptr_t(memory) + size; });
        return found;
    };

    scan::Query number = scan::Query::parse("uint64:0x1122334455667788");
    auto aligned = expected;
    std::erase_if(aligned, [](uintptr_t at) { return at % 8 != 0; });
    CHECK(aligned.size() == expected.size() - 2);
    CHECK(inMemory(number) == aligned);
    number.align = 1;
    CHECK(inMemory(number) == expected);
    CHECK(inMemory(scan::Query::parse("88 77 66 ?? 44 33 22 11")) == expected);

    kill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);
    munmap(memory, size);
}

/** Compare every kind of step with a simple implementation, on random memory */
template <typename T>
static void checkNarrowing(value::Type type, size_t align, unsigned seed)
{
    const size_t size = 6 * 1024 * 1024 + PAGE * 3; // more than one chunk
    auto* memory = static_cast<uint8_t*>(mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    std::mt19937 random(seed);
    // Some pages with many matches, and some with few
    for (size_t i = 0; i < size; i++) memory[i] = i / PAGE % 3 == 0 ? random() % 3 : random();

    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t pid = fork();
    if (pid == 0) {
        alarm(60);
        volatile uint8_t sum = 0;
        for (size_t i = 0; i < size; i += PAGE) sum = sum + memory[i]; // shared pages have to be used by this process too
        if (write(ready[1], "x", 1) != 1) _exit(1);
        for (;;) pause();
    }
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1);
    close(ready[0]);
    close(ready[1]);

    CHECK(proc::attach(pid));
    const scan::Scanner scanner(pid, [&](const proc::Map& map) { return map.contains(uintptr_t(memory)); });
    CHECK(proc::detach(pid));

    auto load = [](const uint8_t* at) { T number; memcpy(&number, at, sizeof(T)); return number; };
    std::vector<uint8_t> before(memory, memory + size);
    std::vector<size_t> expected;
    auto check = [&](const scan::ScanResults& results) {
        CHECK(results.count() == expected.size());
        const auto matches = results.matches(size);
        bool ok = matches.size() == expected.size();
        for (size_t i = 0; ok && i < matches.size(); i++) {
            ok = matches[i].address == uintptr_t(memory) + expected[i] && memcmp(matches[i].value.data(), memory + expected[i], sizeof(T)) == 0;
        }
        CHECK(ok);
    };

    const std::string path = std::format("/tmp/fatigue-test-{}-{}", getpid(), pid);
    scan::Query query = scan::Query::parse(value::typeName(type));
    query.align = align;
    {
        auto results = scan::ScanResults::create(path, pid, query);
        CHECK(results.scan(scanner, query) == (size - sizeof(T)) / align + 1);
        for (size_t i = 0; i + sizeof(T) <= size; i += align) expected.push_back(i);
        check(results);
    }
    for (const char* step : {"unchanged", "changed", "increased", "back", "decreased", "0..2", "unchanged"}) {
        for (int i = 0; i < 200000; i++) memory[random() % size] = random() % 3;
        auto results = scan::ScanResults::open(path); // like the CLI, it is a new process every time
        const std::string name = step;
        static std::vector<size_t> old;
        static std::vector<uint8_t> oldMemory;
        if (name == "back") {
            results.back();
            expected = old;
            CHECK(results.count() == expected.size());
            before = oldMemory;
            continue;
        }
        old = expected;
        oldMemory = before;
        std::erase_if(expected, [&](size_t at) {
            const T was = load(&before[at]), is = load(memory + at);
            const bool same = memcmp(&before[at], memory + at, sizeof(T)) == 0;
            return !(name == "changed" ? !same : name == "unchanged" ? same : name == "increased" ? is > was : name == "decreased" ? is < was : is >= 0 && is <= 2);
        });
        const uint64_t count = results.next(scanner, results.parseCondition(name));
        CHECK(count == expected.size());
        if (expected.empty()) { expected = old; continue; }
        before.assign(memory, memory + size);
        check(results);
    }
    unlink(path.c_str());
    kill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);
    munmap(memory, size);
}

TEST(narrowing_down_int8) { checkNarrowing<int8_t>(value::Type::Int8, 1, 1); }
TEST(narrowing_down_int32) { checkNarrowing<int32_t>(value::Type::Int32, 4, 2); }
TEST(narrowing_down_unaligned) { checkNarrowing<uint16_t>(value::Type::UInt16, 1, 3); }
TEST(narrowing_down_float) { checkNarrowing<float>(value::Type::Float, 4, 4); }
TEST(narrowing_down_far_apart) { checkNarrowing<double>(value::Type::Double, 64, 5); }

/** Compare with a simple search, on random pointers between a few pages. Two of those are modules */
template <typename Pointer>
static void checkPointers(int flags, unsigned seed)
{
    const size_t pages = 6, size = PAGE * pages, perPage = PAGE / sizeof(Pointer);
    auto* memory = static_cast<uint8_t*>(mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | flags, -1, 0));
    if (memory == MAP_FAILED) throw std::runtime_error("mmap");
    const uintptr_t base = reinterpret_cast<uintptr_t>(memory);
    auto* slots = reinterpret_cast<Pointer*>(memory);
    std::mt19937 random(seed);
    // The other numbers are not pointers, or point to a module, or are not aligned
    for (size_t i = 0; i < 900; i++) slots[random() % (pages * perPage)] = base + random() % (size / 4) * 4;
    for (size_t i = 0; i < 400; i++) slots[random() % (pages * perPage)] = random();
    for (size_t i = 0; i < 50; i++) slots[random() % (pages * perPage)] = base + random() % size;
    slots[3 * perPage + 5] = base + PAGE * 3 + 5 * sizeof(Pointer); // points to itself

    int ready[2];
    CHECK(pipe(ready) == 0);
    const pid_t pid = fork();
    if (pid == 0) {
        alarm(60);
        volatile uint8_t sum = 0;
        for (size_t i = 0; i < size; i += PAGE) sum = sum + memory[i];
        if (write(ready[1], "x", 1) != 1) _exit(1);
        for (;;) pause();
    }
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1);
    close(ready[0]);
    close(ready[1]);
    CHECK(proc::attach(pid));
    const scan::Scanner scanner(pid, [&](const proc::Map& map) { return map.contains(base); });
    CHECK(proc::detach(pid));

    // These don't end at a page, and are in the same map as everything else
    const std::vector<pointers::Module> modules{
        {Region(pid, base + PAGE, base + PAGE * 2 - 64, "a file+1.exe"), true},
        {Region(pid, base + PAGE * 4, base + PAGE * 5 + 64, "b.dll"), false},
    };
    auto isModule = [&](uintptr_t at) { return modules[0].region.contains(at) || modules[1].region.contains(at); };
    auto isPointer = [&](uintptr_t value) { return value >= base && value < base + size && value % 4 == 0 && !isModule(value); };

    pointers::Options options;
    options.pointerSize = sizeof(Pointer);
    options.maxOffset = 240;
    options.depth = 4;
    const uintptr_t target = base + PAGE * 3 + 1234;

    std::vector<std::string> expected;
    for (auto& module : modules) {
        for (uintptr_t start = module.region.start; start < module.region.end; start += sizeof(Pointer)) {
            std::vector<uintptr_t> path{start};
            std::vector<int64_t> offsets;
            auto visit = [&](auto& self) -> void {
                const uintptr_t value = slots[(path.back() - base) / sizeof(Pointer)];
                if (!isPointer(value)) return;
                if (target >= value && target - value <= options.maxOffset) {
                    offsets.push_back(target - value);
                    expected.push_back(pointers::Chain{module.region.name, start - module.region.start, offsets}.toString());
                    offsets.pop_back();
                }
                if (path.size() == size_t(options.depth)) return;
                for (uintptr_t next = value; next <= value + options.maxOffset && next < base + size; next++) {
                    if ((next - base) % sizeof(Pointer) != 0 || isModule(next) || std::ranges::contains(path, next)) continue;
                    path.push_back(next);
                    offsets.push_back(next - value);
                    self(self);
                    path.pop_back();
                    offsets.pop_back();
                }
            };
            visit(visit);
        }
    }

    const auto found = pointers::find(scanner, modules, target, options);
    CHECK(!found.isLimited);
    std::vector<std::string> texts;
    for (auto& chain : found.chains) {
        texts.push_back(chain.toString());
        CHECK(pointers::Chain::parse(texts.back()) == chain);
    }
    auto sorted = texts;
    std::ranges::sort(sorted);
    std::ranges::sort(expected);
    CHECK(expected.size() > 20);
    CHECK(sorted == expected);
    if (found.chains.empty()) {
        kill(pid, SIGKILL);
        return;
    }

    // The best ones are kept if there are too many
    options.maxChains = expected.size() / 2;
    const auto limited = pointers::find(scanner, modules, target, options);
    CHECK(limited.isLimited && !limited.chains.empty() && limited.chains.size() <= options.maxChains);
    for (size_t i = 0; i < limited.chains.size(); i++) CHECK(limited.chains[i] == found.chains[i]);

    auto all = pointers::check(scanner, modules, found.chains, sizeof(Pointer), [&](uintptr_t at) { return at == target; });
    CHECK(all.size() == found.chains.size());
    // Break one pointer that is used
    const auto& first = found.chains.front();
    const auto& module = modules[first.module == "b.dll"].region;
    slots[(module.start + first.offset - base) / sizeof(Pointer)] = 0;
    all = pointers::check(scanner, modules, found.chains, sizeof(Pointer), [&](uintptr_t at) { return at == target; });
    const auto broken = std::ranges::count_if(found.chains, [&](auto& chain) { return chain.module == first.module && chain.offset == first.offset; });
    CHECK(all.size() == found.chains.size() - broken);

    kill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);
    munmap(memory, size);
}

TEST(finding_pointers) { for (unsigned seed : {1, 2, 3}) checkPointers<uint64_t>(0, seed); }
#ifdef MAP_32BIT
TEST(finding_32_bit_pointers) { for (unsigned seed : {1, 2, 3}) checkPointers<uint32_t>(MAP_32BIT, seed); }
#endif

TEST(attach_explains_that_something_else_is_attached)
{
    Counter counter;
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t other = fork();
    if (other == 0) {
        const char ok = proc::attach(counter.pid) ? 'y' : 'n';
        if (write(ready[1], &ok, 1) != 1) _exit(1);
        for (;;) pause();
    }
    char ok = 'n';
    CHECK(read(ready[0], &ok, 1) == 1 && ok == 'y');
    std::string error;
    CHECK(!proc::attach(counter.pid, &error));
    CHECK(error.contains(std::format("process {} ", other)));
    kill(other, SIGKILL);
    waitpid(other, nullptr, 0);
    close(ready[0]);
    close(ready[1]);
}

TEST(process_resumes_if_we_exit_without_detaching)
{
    Counter counter;
    pid_t tracer = fork();
    if (tracer == 0) _exit(proc::attach(counter.pid) && !counter.isRunning() ? 0 : 1);
    int status = -1;
    waitpid(tracer, &status, 0);
    CHECK(status == 0);
    CHECK(counter.isRunning());
}

TEST(attach_does_not_lose_signals_or_leave_the_process_stopped)
{
    Counter counter;
    for (int i = 1; i <= 100; i++) {
        kill(counter.pid, SIGUSR1);
        CHECK(proc::attach(counter.pid));
        CHECK(proc::detach(counter.pid));
        for (int wait = 0; counter.shared->signals < i && wait < 1000; wait++) usleep(100);
        CHECK(counter.shared->signals == i);
    }
    CHECK(counter.isRunning());
}

TEST(attach_keeps_a_stopped_process_stopped)
{
    Counter counter;
    kill(counter.pid, SIGSTOP);
    while (counter.isRunning()) {}
    CHECK(proc::attach(counter.pid));
    CHECK(proc::detach(counter.pid));
    CHECK(!counter.isRunning());
    kill(counter.pid, SIGCONT);
    CHECK(counter.isRunning());
}

TEST(elf_with_bogus_header_sizes)
{
    for (int phentsize : {0, 1, 4000, 65535}) {
        Child child([=](uint8_t* memory) {
            auto* header = reinterpret_cast<Elf64_Ehdr*>(memory);
            memcpy(header->e_ident, ELFMAG, SELFMAG);
            header->e_ident[EI_CLASS] = ELFCLASS64;
            header->e_phoff = sizeof(Elf64_Ehdr);
            header->e_phentsize = phentsize;
            header->e_phnum = 1;
        });
        proc::Map map = child.map();
        elf::ElfMap elf(map);
        CHECK(elf.segments().empty());
        CHECK(!elf.getLoadedRegion().isValid());
    }
}

TEST(pe_section_names)
{
    Child child([](uint8_t* memory) {
        memset(memory, 0, PAGE);
        auto* dos = reinterpret_cast<pe::DosHeader*>(memory);
        dos->magic = pe::DOS_MAGIC;
        dos->coffHeaderOffset = 0x80;
        auto* coff = reinterpret_cast<pe::CoffHeader*>(memory + 0x80);
        coff->signature = pe::PE_SIGNATURE;
        coff->sectionCount = 2;
        coff->optionalHeaderSize = 0xF0;
        auto* magic = reinterpret_cast<uint16_t*>(memory + 0x80 + sizeof(pe::CoffHeader));
        *magic = pe::PE32PLUS_MAGIC;
        auto* sections = reinterpret_cast<pe::SectionHeader*>(memory + 0x80 + sizeof(pe::CoffHeader) + 0xF0);
        memcpy(sections[0].name, ".textbss", 8); // no room for a terminator
        sections[0].virtualSize = 0x41414141;    // "AAAA"
        memcpy(sections[1].name, ".CRT", 4);
        sections[1].virtualSize = 0x10;
    });
    proc::Map map = child.map();
    pe::PeMap pe(map);
    CHECK(pe.isValid());
    CHECK(pe.getSections().size() == 2);
    CHECK(pe.getSections().at(0).name == ".textbss");
    CHECK(pe.getSection(".textbss").isValid());
    CHECK(pe.getSection("crt").isValid());
    CHECK(!pe.getSection(".nope").isValid());
}

int main()
{
    log::setLogLevel(log::LogLevel::Quiet);
    return test::runAll();
}
