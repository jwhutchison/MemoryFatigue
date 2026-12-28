#include <algorithm>
#include <atomic>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unistd.h>
#include "scan.hpp"

namespace fatigue::scan {
    static const size_t CHUNK_SIZE = 4 * 1024 * 1024;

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

    /** Call a function with a value of a number type */
    template <typename Function>
    static void withNumberType(value::Type type, Function function)
    {
        switch (type) {
            case value::Type::Int8: return function(int8_t{});
            case value::Type::Int16: return function(int16_t{});
            case value::Type::Int32: return function(int32_t{});
            case value::Type::Int64: return function(int64_t{});
            case value::Type::UInt8: return function(uint8_t{});
            case value::Type::UInt16: return function(uint16_t{});
            case value::Type::UInt32: return function(uint32_t{});
            case value::Type::UInt64: return function(uint64_t{});
            case value::Type::Float: return function(float{});
            case value::Type::Double: return function(double{});
            case value::Type::Utf8: case value::Type::Utf16: return;
        }
    }

    Query Query::parse(std::string_view text)
    {
        Query query;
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

    /** Call add with the index of every number from min to max */
    template <typename T, typename Add>
    static void findNumbers(const uint8_t* data, size_t starts, size_t align, const Query& query, Add add)
    {
        T min, max;
        memcpy(&min, query.min.data(), sizeof(T));
        memcpy(&max, query.max.data(), sizeof(T));
        auto matches = [&](size_t i) {
            T number;
            memcpy(&number, data + i, sizeof(T));
            return (number >= min) & (number <= max);
        };

        // Most blocks have no matches at all, and checking for that can be vectorized
        const size_t block = 256 * align;
        size_t i = 0;
        for (; i + block <= starts; i += block) {
            unsigned any = 0;
            for (size_t j = 0; j < 256; j++) any |= matches(i + j * align);
            if (any) for (size_t j = 0; j < 256; j++) if (matches(i + j * align)) add(i + j * align);
        }
        for (; i < starts; i += align) if (matches(i)) add(i);
    }

    /** Call add with the index of every match that begins before starts. Data must be long enough for the last one */
    template <typename Add>
    static void findMatches(const uint8_t* data, size_t starts, const Query& query, Add add)
    {
        const size_t align = query.align;
        if (!query.type) {
            const auto& pattern = query.pattern;
            for (uintptr_t match : search::search(data, starts + query.size() - 1, pattern)) if (match % align == 0) add(match);
            return;
        }
        withNumberType(*query.type, [&]<typename T>(T) { findNumbers<T>(data, starts, align, query, add); });
    }

    Result Scanner::scan(const Query& query, size_t limit) const
    {
        const size_t size = query.size();
        const size_t pageSize = sysconf(_SC_PAGESIZE);
        if (size == 0 || size > CHUNK_SIZE) throw std::invalid_argument("Nothing to scan for, or too long");
        // Every page starts at a multiple of align, so that an index in a chunk has the same alignment as its address
        if (query.align == 0 || pageSize % query.align != 0) throw std::invalid_argument("Alignment must be a power of 2, up to the size of a page");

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

        Result result;
        std::mutex mutex;
        std::exception_ptr error;
        std::atomic<size_t> next{0};

        auto work = [&] {
            std::vector<uint8_t> buffer(CHUNK_SIZE + size);
            std::vector<uint64_t> pages(CHUNK_SIZE / pageSize);
            std::vector<uintptr_t> addresses;
            uint64_t count = 0, scanned = 0;

            // Scan for matches that begin in part of a chunk
            auto scanPart = [&](uintptr_t start, uintptr_t end, uintptr_t mapEnd) {
                const size_t firstAddress = addresses.size();
                while (start < end) {
                    const size_t want = std::min<uintptr_t>(end + size - 1, mapEnd) - start;
                    size_t got = 0;
                    while (got < want) {
                        const ssize_t bytes = pread64(m_files->mem, buffer.data() + got, want - got, start + got);
                        if (bytes < 0 && errno == EINTR) continue;
                        if (bytes <= 0) break;
                        got += bytes;
                    }
                    if (got >= size) {
                        const size_t starts = std::min<size_t>(got - size + 1, end - start);
                        findMatches(buffer.data(), starts, query, [&](size_t i) {
                            count++;
                            // Chunks are not done in order, so keep enough of each for any order
                            if (addresses.size() - firstAddress < limit) addresses.push_back(start + i);
                        });
                    }
                    scanned += std::min<size_t>(got, end - start);
                    if (got == want) break;
                    start = (start + got) / pageSize * pageSize + pageSize; // not readable, continue after it
                }
            };

            for (size_t i; (i = next++) < chunks.size();) {
                const Chunk& chunk = chunks[i];
                const size_t pageCount = (chunk.end - chunk.start) / pageSize;
                const ssize_t pagesSize = pageCount * sizeof(uint64_t);
                if (!chunk.skipUnused || pread64(m_files->pagemap, pages.data(), pagesSize, chunk.start / pageSize * sizeof(uint64_t)) != pagesSize) {
                    scanPart(chunk.start, chunk.end, chunk.mapEnd);
                } else {
                    auto isUsed = [&](size_t page) { return pages[page] >> 62 != 0; }; // present or swapped
                    for (size_t page = 0; page < pageCount;) {
                        if (!isUsed(page)) { page++; continue; }
                        size_t last = page;
                        while (last < pageCount && isUsed(last)) last++;
                        scanPart(chunk.start + page * pageSize, chunk.start + last * pageSize, chunk.mapEnd);
                        page = last;
                    }
                }

                // Don't let every chunk add up to a lot of memory
                if (addresses.size() > limit * 4) {
                    std::nth_element(addresses.begin(), addresses.begin() + limit, addresses.end());
                    addresses.resize(limit);
                }
            }

            std::lock_guard lock(mutex);
            result.count += count;
            result.scanned += scanned;
            result.addresses.insert(result.addresses.end(), addresses.begin(), addresses.end());
        };

        auto safeWork = [&] {
            try {
                work();
            } catch (...) {
                std::lock_guard lock(mutex);
                error = std::current_exception();
            }
        };

        // Leave something for the process, it is still running
        const size_t threadCount = std::clamp<size_t>(std::thread::hardware_concurrency() / 2, 1, 8);
        {
            std::vector<std::jthread> threads;
            for (size_t i = 1; i < std::min(threadCount, chunks.size()); i++) threads.emplace_back(safeWork);
            safeWork();
        }
        if (error) std::rethrow_exception(error);

        std::sort(result.addresses.begin(), result.addresses.end());
        if (result.addresses.size() > limit) result.addresses.resize(limit);
        return result;
    }
} // namespace fatigue::scan
