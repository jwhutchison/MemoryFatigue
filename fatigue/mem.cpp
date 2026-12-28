#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <format>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <unistd.h>
#include "mem.hpp"

namespace fatigue::mem {

    AccessMethod s_accessMethod{AccessMethod::SYS};

    void setAccessMethod(AccessMethod method) { s_accessMethod = method; }
    AccessMethod getAccessMethod() { return s_accessMethod; }

    namespace sys {
        ssize_t read(pid_t pid, uintptr_t address, void* buffer, size_t size)
        {
            if (pid <= 0 || address <= 0 || size <= 0) return 0;

            struct iovec local = { .iov_base = buffer, .iov_len = size };
            struct iovec remote = { .iov_base = reinterpret_cast<void*>(address), .iov_len = size };

            ssize_t bytesRead = process_vm_readv(pid, &local, 1, &remote, 1, 0);
            return bytesRead;
        }

        ssize_t write(pid_t pid, uintptr_t address, const void* buffer, size_t size)
        {
            if (pid <= 0 || address <= 0 || size <= 0) return 0;

            struct iovec local = { .iov_base = const_cast<void*>(buffer), .iov_len = size };
            struct iovec remote = { .iov_base = reinterpret_cast<void*>(address), .iov_len = size };

            ssize_t bytesWritten = process_vm_writev(pid, &local, 1, &remote, 1, 0);
            return bytesWritten;
        }
    } // namespace sys

    namespace io {
        ssize_t read(pid_t pid, uintptr_t address, void* buffer, size_t size)
        {
            if (pid <= 0 || address <= 0 || size <= 0) return 0;

            int fd = open(std::format("/proc/{}/mem", pid).c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0) return -1;

            ssize_t bytesRead = pread64(fd, buffer, size, address);

            // Don't let close() clobber the errno callers want to report
            int error = errno;
            close(fd);
            errno = error;

            return bytesRead;
        }

        ssize_t write(pid_t pid, uintptr_t address, const void* buffer, size_t size)
        {
            if (pid <= 0 || address <= 0 || size <= 0) return 0;

            int fd = open(std::format("/proc/{}/mem", pid).c_str(), O_RDWR | O_CLOEXEC);
            if (fd < 0) return -1;

            ssize_t bytesWritten = pwrite64(fd, buffer, size, address);

            int error = errno;
            close(fd);
            errno = error;

            return bytesWritten;
        }
    } // namespace io

    namespace trace {
        // PTRACE can only transfer whole words. Always use aligned words, because they never straddle
        // two pages (an unaligned word at the end of a mapping would fail), and copy only the bytes asked for.
        struct Word {
            uintptr_t address;
            size_t skip;  // bytes in the word before the ones we want
            size_t count; // bytes in the word that we want

            Word(uintptr_t at, size_t remaining)
                : address(at - at % sizeof(long)), skip(at % sizeof(long)),
                  count(std::min(sizeof(long) - skip, remaining)) {}
        };

        ssize_t read(pid_t pid, uintptr_t address, void* buffer, size_t size)
        {
            if (pid <= 0 || address <= 0 || size <= 0) return 0;

            size_t bytesRead = 0;

            while (bytesRead < size)
            {
                Word word(address + bytesRead, size - bytesRead);

                errno = 0;
                long data = ptrace(PTRACE_PEEKDATA, pid, word.address, 0);
                if (errno != 0) return bytesRead > 0 ? static_cast<ssize_t>(bytesRead) : -1;

                memcpy(static_cast<uint8_t*>(buffer) + bytesRead, reinterpret_cast<uint8_t*>(&data) + word.skip, word.count);
                bytesRead += word.count;
            }

            return bytesRead;
        }

        ssize_t write(pid_t pid, uintptr_t address, const void* buffer, size_t size)
        {
            if (pid <= 0 || address <= 0 || size <= 0) return 0;

            size_t bytesWritten = 0;

            while (bytesWritten < size)
            {
                Word word(address + bytesWritten, size - bytesWritten);
                long data = 0;

                // For a partial word, read it first so the neighboring bytes are preserved
                if (word.count < sizeof(data)) {
                    errno = 0;
                    data = ptrace(PTRACE_PEEKDATA, pid, word.address, 0);
                    if (errno != 0) return bytesWritten > 0 ? static_cast<ssize_t>(bytesWritten) : -1;
                }

                memcpy(reinterpret_cast<uint8_t*>(&data) + word.skip, static_cast<const uint8_t*>(buffer) + bytesWritten, word.count);

                if (ptrace(PTRACE_POKEDATA, pid, word.address, data) != 0)
                    return bytesWritten > 0 ? static_cast<ssize_t>(bytesWritten) : -1;

                bytesWritten += word.count;
            }

            return bytesWritten;
        }
    } // namespace trace
}
