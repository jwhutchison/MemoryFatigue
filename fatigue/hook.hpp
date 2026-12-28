#pragma once

#include <cstdint>
#include <vector>
#include "proc.hpp"

/** Run extra code at some place in a process (64-bit x86 only) */
namespace fatigue::hook {
    /** The jump that replaces the original code */
    inline constexpr size_t JUMP_SIZE = 5;
    inline constexpr size_t MAX_CODE_SIZE = 64 * 1024;

    struct Hook {
        /** The code that is replaced, whole instructions */
        uintptr_t site{0};
        /** Goes there: a jump to the new code, and nothing for the rest of the size */
        std::vector<uint8_t> jump;

        /** Where the new code goes, in memory that isn't used yet */
        uintptr_t address{0};
        /** The new code, and a jump to what is after the site */
        std::vector<uint8_t> code;

        /** Size of the memory for the code */
        size_t size() const;
    };

    /**
     * Choose where to put the code, without changing anything. The process must be attached, until the hook is used
     * @param length How much to replace, at least JUMP_SIZE
     * @param others Hooks that will be used at the same time
     * @throws std::runtime_error
     */
    Hook plan(pid_t pid, uintptr_t site, size_t length, const std::vector<uint8_t>& code, const std::vector<Hook>& others = {});

    /**
     * Make sure that nothing is in the middle of the code that will be replaced. Threads that are there run until they
     * are past it
     * @param filter Only search some of the maps for return addresses
     * @throws std::runtime_error if something will return there
     */
    void clearSite(pid_t pid, const Hook& hook, const std::function<bool(const proc::Map&)>& filter = nullptr);

    /**
     * Create the memory for the code, and write it. It isn't used until the jump is written to the site
     * To undo a hook, only restore the site. The memory has to stay, because a thread could still be using it
     * @throws std::runtime_error
     */
    void install(pid_t pid, const Hook& hook);

    /** Free the memory again. Only safe if nothing has run since it was installed */
    void uninstall(pid_t pid, const Hook& hook);
} // namespace fatigue::hook
