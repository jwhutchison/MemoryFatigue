#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
#include "scan.hpp"

namespace fatigue::scan {
    /** Something is wrong with a results file, not with the process */
    struct FileError : std::runtime_error {
        using std::runtime_error::runtime_error;
    };

    /** Which of the earlier matches to keep */
    struct Condition {
        enum class Kind { Changed, Unchanged, Increased, Decreased, Matches, Addresses };
        Kind kind{Kind::Changed};
        /** For Matches: what the value has to be now */
        Query query;
        /** For Addresses: only keep these, must be sorted */
        std::vector<uintptr_t> addresses;
    };

    /**
     * @brief Matches of a scan in a file, with their values, so that they can be narrowed down later
     * Every step is kept, to be able to go back. The file is only useful for one process, on the machine that made it
     */
    class ScanResults {
    public:
        struct Match {
            uintptr_t address;
            std::vector<uint8_t> value;
        };

        /** The longest value that can be saved */
        static constexpr size_t MAX_SIZE = 1024;

        /** Create a file. It is deleted again if no step is saved. @throws FileError, also if it exists */
        static ScanResults create(const std::string& path, pid_t pid, const Query& query);
        /** @throws FileError */
        static ScanResults open(const std::string& path);

        ScanResults(ScanResults&& other) noexcept;
        ScanResults(const ScanResults&) = delete;
        ScanResults& operator=(const ScanResults&) = delete;
        ~ScanResults();

        pid_t pid() const { return m_header.pid; }
        /** Whether the process that was scanned is still running */
        bool isProcessRunning() const;
        /** Type of the numbers, or nothing if they are bytes */
        std::optional<value::Type> type() const;
        size_t size() const { return m_header.size; }
        size_t align() const { return m_header.align; }
        uint32_t steps() const { return m_header.steps; }
        /** Matches in the last step */
        uint64_t count() const { return m_step.count; }

        /**
         * Parse changed, unchanged, increased, decreased, or a value. The type of the value is optional
         * @throws std::invalid_argument
         */
        Condition parseCondition(std::string_view text) const;

        /**
         * Save the first step. A step without matches is never saved
         * @param addresses Only save these if there are any, must be sorted
         * @return number of matches
         */
        uint64_t scan(const Scanner& scanner, const Query& query, const std::vector<uintptr_t>* addresses = nullptr);

        /** Save another step with the matches that fit. If there are none, the last step stays */
        uint64_t next(const Scanner& scanner, const Condition& condition);

        /** Remove the last step. @throws FileError if it is the only one */
        void back();

        /** Get the first matches of the last step, sorted by address */
        std::vector<Match> matches(size_t limit) const;

    private:
        struct Header {
            char magic[8];
            int32_t pid;
            int32_t type;
            uint64_t startTime;
            char bootId[40];
            uint32_t size;
            uint32_t align;
            uint32_t steps;
            uint32_t unused;
            /** Position of the last step, and the end of it. Anything after that was never finished */
            uint64_t step;
            uint64_t end;
        };

        /** Followed by the batches, sorted by address */
        struct Step {
            uint64_t previous;
            uint64_t previousEnd;
            uint64_t count;
            uint64_t batches;
        };

        /** Some pages with matches. These can be anywhere in the file, because several threads write them */
        struct Batch {
            uint64_t address;
            uint64_t position;
            uint64_t length;
        };

        class Writer;

        std::string m_path;
        int m_file{-1};
        Header m_header{};
        Step m_step{};
        std::vector<Batch> m_batches;

        ScanResults() = default;
        void readAt(uint64_t position, void* data, size_t length) const;
        void writeAt(uint64_t position, const void* data, size_t length);
        void loadStep();
        std::vector<uint8_t> loadBatch(const Batch& batch) const;
    };

    /**
     * Find places where all of the queries match close to each other, in any order
     * @param within The most bytes between the first and last address
     * @return Sorted addresses of all of the matches in those places
     * @throws std::length_error if one of them has too many matches
     */
    std::vector<uintptr_t> scanGroup(const Scanner& scanner, const std::vector<Query>& queries, size_t within);
} // namespace fatigue::scan
