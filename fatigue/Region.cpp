#include <algorithm>
#include <unistd.h>
#include "Region.hpp"

using namespace fatigue::mem;

namespace fatigue {
    /** Check that an offset and size are inside the region, without overflowing */
    static void checkBounds(const Region& region, ssize_t offset, size_t size, const char* action)
    {
        if (offset < 0)
            throw std::out_of_range(std::format("Attempted {} before start of region", action));
        if (size > region.size() || static_cast<size_t>(offset) > region.size() - size)
            throw std::out_of_range(std::format("Attempted {} past end of region", action));
    }

    ssize_t Region::tryRead(ssize_t offset, void* buffer, size_t size) const
    {
        if (!isValid() || !buffer || size == 0) {
            errno = EINVAL;
            return -1;
        }

        size_t total = 0;
        while (total < size) {
            uintptr_t address = start + offset + total;
            uint8_t* out = static_cast<uint8_t*>(buffer) + total;
            ssize_t bytesRead = -1;

            errno = 0;
            switch (method) {
                case AccessMethod::SYS: bytesRead = sys::read(pid, address, out, size - total); break;
                case AccessMethod::IO: bytesRead = io::read(pid, address, out, size - total); break;
                case AccessMethod::PTRACE: bytesRead = trace::read(pid, address, out, size - total); break;
            }

            if (bytesRead <= 0) break;
            total += bytesRead;
        }

        return total > 0 ? static_cast<ssize_t>(total) : -1;
    }

    ssize_t Region::read(ssize_t offset, void* buffer, size_t size) const
    {
        if (!isValid() || !buffer || size == 0) return -1;
        if (enforceBounds) checkBounds(*this, offset, size, "read");

        ssize_t bytesRead = tryRead(offset, buffer, size);

        if (bytesRead < 0) {
            std::string error = strerror(errno);
            logError(std::format("Failed to read {} bytes from {:#x}-{:#x}: {}", size, start + offset, start + offset + size, error));
            throw std::runtime_error(std::format("Read error: {}", error));
        }

        return bytesRead;
    }

    ssize_t Region::write(ssize_t offset, const void* buffer, size_t size) const
    {
        if (!isValid() || !buffer || size == 0) return -1;
        if (enforceBounds) checkBounds(*this, offset, size, "write");

        ssize_t bytesWritten = -1;
        errno = 0;

        if (method == AccessMethod::SYS) {
            bytesWritten = sys::write(pid, start + offset, buffer, size);
            // Syscalls can't write to protected pages (e.g. code), but /proc/pid/mem can
            if (bytesWritten != static_cast<ssize_t>(size) && (bytesWritten >= 0 || errno == EFAULT)) {
                errno = 0;
                bytesWritten = io::write(pid, start + offset, buffer, size);
            }
        } else if (method == AccessMethod::IO) {
            bytesWritten = io::write(pid, start + offset, buffer, size);
        } else if (method == AccessMethod::PTRACE) {
            bytesWritten = trace::write(pid, start + offset, buffer, size);
        } else {
            throw std::runtime_error("Invalid memory access method");
        }

        if (bytesWritten < 0) {
            std::string error = strerror(errno);
            logError(std::format("Failed to write {} bytes to {:#x}-{:#x}: {}", size, start + offset, start + offset + size, error));
            throw std::runtime_error(std::format("Write error: {}", error));
        }

        return bytesWritten;
    }

    std::vector<uintptr_t> Region::find(const void* pattern, size_t patternSize, const std::string& mask, bool first) const
    {
        if (!isValid() || !pattern || patternSize == 0) return {};

        // Read in chunks, so the size of the region (which comes from the process) doesn't decide how much we allocate
        // Chunks overlap by just less than a pattern, so matches across a boundary are found exactly once
        const size_t pageSize = sysconf(_SC_PAGESIZE);
        const size_t chunkSize = std::min(size(), std::max<size_t>(16 * 1024 * 1024, patternSize * 2));
        std::vector<uint8_t> buffer(chunkSize);
        std::vector<uintptr_t> found;
        bool readable = false;

        for (size_t pos = 0; pos < size();) {
            const size_t want = std::min(chunkSize, size() - pos);
            const ssize_t result = tryRead(pos, buffer.data(), want);
            const size_t got = result > 0 ? result : 0;

            if (got > 0) {
                readable = true;
                for (uintptr_t match : search::search(buffer.data(), got, pattern, patternSize, mask, first)) {
                    found.push_back(pos + match);
                    if (first) return found;
                }
            }

            if (got == want) {
                if (pos + got >= size()) break;
                pos += got - (patternSize - 1);
            } else {
                // Hit an unreadable page, continue after it
                const uintptr_t stopped = start + pos + got;
                pos = stopped - stopped % pageSize + pageSize - start;
            }
        }

        if (!readable) {
            logError(std::format("Failed to read any memory in {}", toString()));
            throw std::runtime_error("Read error: region is not readable");
        }

        return found;
    }

    std::vector<uintptr_t> Region::find(std::string_view pattern, bool first) const
    {
        search::Pattern parsed = search::parsePattern(pattern);
        return find(parsed.bytes.data(), parsed.bytes.size(), parsed.mask, first);
    }
} // namespace fatigue
