// A process for the CLI tests to inspect
// Prints the address of its data, and waits to be killed. Prints answer() for every SIGUSR1
// If given a file, it is mapped like Wine maps an executable: headers (r--), .text (r-x), .data (rw-)

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

volatile unsigned char needle[16] = {0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0xCA, 0xFE, 1, 2, 3, 4, 5, 6, 7, 8};

static volatile unsigned char duplicate[4] = {0xB1, 0xB1, 0xB1, 0xB1};
unsigned char readExtraDuplicate();

extern "C" __attribute__((noinline)) int answer() { return 42; }

#ifdef __x86_64__
// A place for hooks: mov eax, edi; add eax, 0x11223344; ret
extern "C" int hooked(int);
asm(".text\n.globl hooked\n.type hooked, @function\nhooked:\n.byte 0x89, 0xF8, 0x05, 0x44, 0x33, 0x22, 0x11, 0xC3\n.size hooked, 8\n");
#endif

namespace demo {
    __attribute__((noinline)) int add(int a, int b) { return a + b; }
}

// Pointers to follow: chain -> Node + 0x10 -> Node + 0x20 = value
struct Node {
    char padding[0x10];
    Node* next;
    char padding2[8];
    int value;
    float speed;
    char16_t text[8];
};
extern "C" { Node* chain; }

static volatile sig_atomic_t asked = 0;

int main(int argc, char* args[])
{
    alarm(120); // never outlive a crashed test

    // The CLI is not our parent, so allow it to attach regardless of ptrace_scope
    if (!getenv("RESTRICT_PTRACE")) prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);

    void* address = const_cast<unsigned char*>(needle);
    if (argc > 1) {
        int file = open(args[1], O_RDONLY);
        char* base = static_cast<char*>(mmap(nullptr, 0x3000, PROT_READ, MAP_PRIVATE, file, 0));
        if (base == MAP_FAILED) return 1;
        mprotect(base + 0x1000, 0x1000, PROT_READ | PROT_EXEC);
        mprotect(base + 0x2000, 0x1000, PROT_READ | PROT_WRITE);
        // A shared, read-only mapping can't be written by anyone, to test failed writes
        if (getenv("UNWRITABLE_DATA")) mmap(base + 0x2000, 0x1000, PROT_READ, MAP_SHARED | MAP_FIXED, file, 0x2000);
        address = base;
    }


    chain = static_cast<Node*>(calloc(1, sizeof(Node)));
    chain->next = static_cast<Node*>(calloc(1, sizeof(Node)));
    chain->next->value = 0x5CA1AB1E;
    chain->next->speed = 1234.5f;
    memcpy(chain->next->text, u"Zażółć!", 16);

    // Reserved but not used, like many runtimes do
    mmap(nullptr, size_t(64) << 30, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);

    // Memory that 32-bit pointers can point to
    if (getenv("LOW_MEMORY")) {
        auto* low = static_cast<unsigned*>(mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0));
        low[4] = 0x5CA1AB1F;
    }

    // Block the signal except while waiting, so that it can't arrive between checking and waiting
    sigset_t blocked, waiting;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    sigprocmask(SIG_BLOCK, &blocked, &waiting);
    signal(SIGUSR1, [](int) { asked = 1; });

    // The tests start as soon as they see this, so everything has to be ready
    printf("%p\n", address);
    fflush(stdout);

    for (;;) {
        sigsuspend(&waiting);
        if (!asked) continue;
        asked = 0;
        printf("%d\n", demo::add(answer(), duplicate[0] - 0xB1 + readExtraDuplicate() - 0xB2));
#ifdef __x86_64__
        if (getenv("HOOKED")) printf("%d\n", hooked(1));
#endif
        fflush(stdout);
    }
}
