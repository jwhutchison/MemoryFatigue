#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>
#include "proc.hpp"
#include "value.hpp"

/** Search all of the writable memory of a process */
namespace fatigue::scan {
    /** What to look for */
    struct Query {
        /** Find these bytes... */
        search::Pattern pattern;

        /** ...or numbers of this type, from min to max (including both), as bytes */
        std::optional<value::Type> type;
        std::vector<uint8_t> min, max;

        /** Only look at addresses that are a multiple of this */
        size_t align{1};

        size_t size() const { return type ? value::sizeOf(*type) : pattern.bytes.size(); }

        /**
         * Parse a hex pattern, type:value or type:min..max
         * Numbers are aligned to their size by default, because compilers do that too
         * @throws std::invalid_argument
         */
        static Query parse(std::string_view text);
    };

    struct Result {
        /** Number of matches */
        uint64_t count{0};
        /** The lowest addresses that match, up to the limit */
        std::vector<uintptr_t> addresses;
        /** Bytes that were searched */
        uint64_t scanned{0};
    };

    /**
     * @brief Access to the memory of a process that can be used after detaching
     * Create it while attached. Permission is only checked when it is created, so the process can run while it is scanned
     */
    class Scanner {
        struct Files;
        std::shared_ptr<const Files> m_files;
        std::vector<proc::Map> m_maps;
    public:
        /**
         * @param filter Only search some of the maps
         * @throws std::runtime_error if the memory can't be opened
         */
        explicit Scanner(pid_t pid, std::function<bool(const proc::Map&)> filter = nullptr);

        /** Maps that will be searched: readable and writable, except devices */
        const std::vector<proc::Map>& maps() const { return m_maps; }

        /**
         * Search every map using several threads
         * Memory that was reserved but never used is skipped, it only contains zeros
         */
        Result scan(const Query& query, size_t limit) const;
    };
} // namespace fatigue::scan
