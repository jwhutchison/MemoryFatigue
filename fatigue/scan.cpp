#include <algorithm>
#include <atomic>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unistd.h>
#include "scan_internal.hpp"

namespace fatigue::scan {
    struct Scanner::Files {
        int mem{-1};
        int pagemap{-1};
        ~Files()
        {
            if (mem >= 0) close(mem);
            if (pagemap >= 0) close(pagemap);
        }
    };

    /** Part of a map, that starts at a page */
    struct Chunk {
        uintptr_t start;
        uintptr_t end;
        /** The end of the map, so that a match can continue after the chunk */
        uintptr_t mapEnd;
        bool skipUnused;
    };

    Query Query::parse(std::string_view text)
    {
        Query query;
        if (const auto any = value::parseType(text); any && !value::isString(*any)) {
            query.type = any;
            query.align = value::sizeOf(*any);
            query.any = true;
            return query;
        }
        const size_t colon = text.find(':');
        const auto type = colon == std::string_view::npos ? std::nullopt : value::parseType(text.substr(0, colon));

        if (!type || value::isString(*type)) {
            const std::string hex = value::toHex(text); // reports unknown types
            if (!hex::isValid(hex)) throw std::invalid_argument("not a valid hex string or type:value");
            query.pattern = search::parsePattern(hex);
            if (query.pattern.mask.starts_with('?')) throw std::invalid_argument("can't start with a wildcard");
            return query;
        }

        const std::string_view value = text.substr(colon + 1);
        const size_t dots = value.find("..");
        query.type = type;
        query.align = value::sizeOf(*type);
        query.min = value::toBytes(*type, value.substr(0, dots));
        query.max = dots == std::string_view::npos ? query.min : value::toBytes(*type, value.substr(dots + 2));
        withNumberType(*type, [&]<typename T>(T) {
            T min, max;
            memcpy(&min, query.min.data(), sizeof(T));
            memcpy(&max, query.max.data(), sizeof(T));
            if (!(min <= max)) throw std::invalid_argument("the range must go from low to high");
        });
        return query;
    }

    bool Query::matches(const std::vector<uint8_t>& data) const
    {
        bool found = false;
        if (data.size() == size()) findMatches(data.data(), 1, *this, [&](size_t) { found = true; });
        return found;
    }

    Scanner::Scanner(pid_t pid, std::function<bool(const proc::Map&)> filter)
    {
        auto files = std::make_shared<Files>();
        files->mem = open(std::format("/proc/{}/mem", pid).c_str(), O_RDONLY | O_CLOEXEC);
        if (files->mem < 0) throw std::runtime_error(std::format("Could not open the memory of process {}: {}", pid, strerror(errno)));
        files->pagemap = open(std::format("/proc/{}/pagemap", pid).c_str(), O_RDONLY | O_CLOEXEC); // optional
        m_files = files;

        m_maps = proc::getMaps(pid, [&](proc::Map& map) {
            // Reading from a device could do anything
            const bool isDevice = map.name.starts_with("/dev/") && !map.name.starts_with("/dev/shm/") && !map.name.starts_with("/dev/zero");
            return map.isValid() && map.isRead() && map.isWrite() && !isDevice && (!filter || filter(map));
        });
    }

    size_t Scanner::readAt(uintptr_t address, void* data, size_t length) const
    {
        size_t got = 0;
        while (got < length) {
            const ssize_t bytes = pread64(m_files->mem, static_cast<uint8_t*>(data) + got, length - got, address + got);
            if (bytes < 0 && errno == EINTR) continue;
            if (bytes <= 0) break;
            got += bytes;
        }
        return got;
    }

    uint64_t Scanner::read(size_t size, const Visitor& visit) const
    {
        const size_t pageSize = sysconf(_SC_PAGESIZE);
        if (size == 0 || size > CHUNK_SIZE) throw std::invalid_argument("Nothing to scan for, or too long");

        std::vector<Chunk> chunks;
        for (auto& map : m_maps) {
            // Memory that isn't from a file is zero until it is used. It has to be skipped, because programs can reserve
            // terabytes. Pages of a real file have content even if they weren't used
            const bool isShared = map.name.starts_with("/memfd:") || map.name.starts_with("/dev/") || map.name.starts_with("/SYSV");
            const bool skipUnused = m_files->pagemap >= 0 && (!map.isFile() || isShared);
            for (uintptr_t start = map.start; start < map.end; start += CHUNK_SIZE) {
                chunks.push_back({start, std::min<uintptr_t>(start + CHUNK_SIZE, map.end), map.end, skipUnused});
            }
        }

        std::atomic<uint64_t> scanned{0};
        parallel(chunks.size(), [&] {
            return [&, buffer = std::vector<uint8_t>(CHUNK_SIZE + size), pages = std::vector<uint64_t>(CHUNK_SIZE / pageSize)](size_t index) mutable {
                const Chunk& chunk = chunks[index];

                // Values can begin in this part, and continue after it
                auto readPart = [&](uintptr_t start, uintptr_t end) {
                    while (start < end) {
                        const size_t want = std::min<uintptr_t>(end + size - 1, chunk.mapEnd) - start;
                        const size_t got = readAt(start, buffer.data(), want);
                        if (got >= size) visit(buffer.data(), std::min<size_t>(got - size + 1, end - start), start);
                        scanned += std::min<size_t>(got, end - start);
                        if (got == want) break;
                        start = (start + got) / pageSize * pageSize + pageSize; // not readable, continue after it
                    }
                };

                const size_t pageCount = (chunk.end - chunk.start) / pageSize;
                const ssize_t pagesSize = pageCount * sizeof(uint64_t);
                if (!chunk.skipUnused || pread64(m_files->pagemap, pages.data(), pagesSize, chunk.start / pageSize * sizeof(uint64_t)) != pagesSize) {
                    return readPart(chunk.start, chunk.end);
                }
                auto isUsed = [&](size_t page) { return pages[page] >> 62 != 0; }; // present or swapped
                for (size_t page = 0; page < pageCount;) {
                    if (!isUsed(page)) { page++; continue; }
                    size_t last = page;
                    while (last < pageCount && isUsed(last)) last++;
                    readPart(chunk.start + page * pageSize, chunk.start + last * pageSize);
                    page = last;
                }
            };
        });
        return scanned;
    }

    Result Scanner::scan(const Query& query, size_t limit) const
    {
        // Every page starts at a multiple of align, so that an index has the same alignment as its address
        if (query.align == 0 || sysconf(_SC_PAGESIZE) % query.align != 0) throw std::invalid_argument("Alignment must be a power of 2, up to the size of a page");

        Result result;
        std::mutex mutex;
        result.scanned = read(query.size(), [&](const uint8_t* data, size_t starts, uintptr_t address) {
            std::vector<uintptr_t> addresses;
            uint64_t count = 0;
            findMatches(data, starts, query, [&](size_t i) {
                count++;
                if (addresses.size() < limit) addresses.push_back(address + i);
            });
            if (count == 0) return;

            std::lock_guard lock(mutex);
            result.count += count;
            auto& all = result.addresses;
            all.insert(all.end(), addresses.begin(), addresses.end());
            // These aren't in order, so keep the lowest, without letting them use a lot of memory
            if (all.size() > limit * 4) {
                std::nth_element(all.begin(), all.begin() + limit, all.end());
                all.resize(limit);
            }
        });

        std::sort(result.addresses.begin(), result.addresses.end());
        if (result.addresses.size() > limit) result.addresses.resize(limit);
        return result;
    }
} // namespace fatigue::scan
