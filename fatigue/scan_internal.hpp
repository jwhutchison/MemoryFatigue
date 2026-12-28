#pragma once

// Shared by the parts of the scanner, not for use outside of it

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <exception>
#include <mutex>
#include <thread>
#include <vector>
#include "scan.hpp"

namespace fatigue::scan {
    /** The most memory that is searched at once */
    inline constexpr size_t CHUNK_SIZE = 4 * 1024 * 1024;

    /** Call a function with a value of a number type */
    template <typename Function>
    inline void withNumberType(value::Type type, Function function)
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

    /** Call add with the index of every number from min to max */
    template <typename T, typename Add>
    void findNumbers(const uint8_t* data, size_t starts, size_t align, const Query& query, Add add)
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
    void findMatches(const uint8_t* data, size_t starts, const Query& query, Add add)
    {
        const size_t align = query.align;
        if (query.any) {
            for (size_t i = 0; i < starts; i += align) add(i);
            return;
        }
        if (!query.type) {
            const auto& pattern = query.pattern;
            for (uintptr_t match : search::search(data, starts + query.size() - 1, pattern)) if (match % align == 0) add(match);
            return;
        }
        withNumberType(*query.type, [&]<typename T>(T) { findNumbers<T>(data, starts, align, query, add); });
    }

    /**
     * Do something for every index below count, using several threads
     * @param makeWorker Called once in every thread, returns the function to call with every index
     */
    template <typename MakeWorker>
    void parallel(size_t count, MakeWorker makeWorker)
    {
        std::mutex mutex;
        std::exception_ptr error;
        std::atomic<size_t> next{0};
        auto work = [&] {
            try {
                auto worker = makeWorker();
                for (size_t i; (i = next++) < count;) worker(i);
            } catch (...) {
                next = count; // the others can stop too
                std::lock_guard lock(mutex);
                error = std::current_exception();
            }
        };

        // Leave something for the process, it is still running
        const size_t threadCount = std::clamp<size_t>(std::thread::hardware_concurrency() / 2, 1, 8);
        {
            std::vector<std::jthread> threads;
            for (size_t i = 1; i < std::min(threadCount, count); i++) threads.emplace_back(work);
            work();
        }
        if (error) std::rethrow_exception(error);
    }
} // namespace fatigue::scan
