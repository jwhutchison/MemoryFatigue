#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>
#include "scan.hpp"

/** Find chains of pointers that lead to an address, from places that are the same every time a program runs */
namespace fatigue::pointers {
    /** A file in the memory of the process. Chains start in one of these */
    struct Module {
        /** Everything that is loaded, with the name of the file */
        Region region;
        /** Whether this belongs to the program itself, and not to the system. Those chains are better */
        bool isOwn{false};
    };

    struct Chain {
        std::string module;
        /** Where the first pointer is in the module */
        uint64_t offset{0};
        /** Read a pointer and add an offset, for each of these */
        std::vector<int64_t> follow;

        /** Like "game.exe+0x3C5A8 0x10,0x48" */
        std::string toString() const;
        /** @throws std::invalid_argument */
        static Chain parse(const std::string& text);
        bool operator==(const Chain&) const = default;
    };

    struct Options {
        /** The most pointers in a chain */
        int depth{6};
        /** The largest offset to add to a pointer */
        uint32_t maxOffset{0x1000};
        /** 4 in 32-bit programs */
        size_t pointerSize{8};
        /** Stop after this many chains. The least likely ones are left out */
        size_t maxChains{2'000'000};
    };

    struct Found {
        /** Most likely first: short, with small offsets that don't skip over something else */
        std::vector<Chain> chains;
        /** Whether there were more than maxChains */
        bool isLimited{false};
        /** Number of pointers in the process that were considered */
        uint64_t pointerCount{0};
    };

    /** Find chains that lead to an address */
    Found find(const scan::Scanner& scanner, const std::vector<Module>& modules, uintptr_t target, const Options& options);

    /** A chain, and the address it leads to now */
    struct Followed {
        Chain chain;
        uintptr_t address;
    };

    /**
     * Follow chains, and keep the ones that lead to an address that is accepted
     * @param accept Several threads call this
     */
    std::vector<Followed> check(const scan::Scanner& scanner, const std::vector<Module>& modules, const std::vector<Chain>& chains,
                                size_t pointerSize, const std::function<bool(uintptr_t)>& accept);

    struct File {
        size_t pointerSize{8};
        std::vector<Chain> chains;

        /** Save as text, one chain per line. Never overwrites a file. @throws scan::FileError */
        void save(const std::string& path) const;
        /** @throws scan::FileError */
        static File load(const std::string& path);
    };
} // namespace fatigue::pointers
