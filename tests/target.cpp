// A process for the CLI tests to inspect
// Prints the address of its data, and waits to be killed
// If given a file, it is mapped like Wine maps an executable: headers (r--), .text (r-x), .data (rw-)

#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

volatile unsigned char needle[16] = {0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0xCA, 0xFE, 1, 2, 3, 4, 5, 6, 7, 8};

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

    printf("%p\n", address);
    fflush(stdout);
    for (;;) pause();
}
