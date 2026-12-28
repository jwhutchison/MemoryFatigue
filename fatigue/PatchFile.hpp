#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fatigue {
    /**
     * @brief A description of one or more patches as text, see docs/patch-files.md
     * Parsing is strict: anything unknown, repeated, or malformed is an error, because a misread
     * patch file would write the wrong thing to a running process
     */
    class PatchFile {
    public:
        static constexpr int VERSION = 1;

        struct Process {
            /** How to find the process and map: portable, for files that are shared */
            std::string status;
            std::string cmdline;
            std::string map;

            /** One exact process: for undo files, never valid after the process exits */
            std::optional<int64_t> pid;
            std::optional<uint64_t> startTime;
            std::string bootId;

            bool isExact() const { return pid && startTime && !bootId.empty(); }
        };

        struct Entry {
            std::string name;

            /** Location by pattern, symbol, or address relative to the start of the section */
            std::string section;
            std::string pattern;
            std::string symbol;
            std::optional<int64_t> match;
            std::optional<int64_t> offset;
            std::optional<uint64_t> address;

            /** Pointers to follow from the location, as a list of offsets */
            std::string follow;

            /** Location by absolute address, only allowed for an exact process */
            std::optional<uint64_t> absolute;

            /** Bytes that must be there before patching (wildcards allowed). All bytes can also be type:value */
            std::string expect;
            /** Bytes to write */
            std::string patch;
            /** Or code to run instead of the bytes in expect */
            std::string hook;
        };

        std::string name;
        std::string description;
        std::string source;
        Process process;
        std::vector<Entry> patches;

        /** @throws std::invalid_argument with the line number, if there is one */
        static PatchFile parse(std::string_view text);
        /** @throws std::invalid_argument, or std::runtime_error if the file can't be read */
        static PatchFile load(const std::string& path);

        /** @throws std::invalid_argument if this could not be parsed again */
        std::string toString() const;

        /** @throws std::invalid_argument if anything is missing or contradictory */
        void validate() const;
    };
} // namespace fatigue
