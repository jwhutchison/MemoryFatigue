#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "elf.hpp"

namespace fatigue::elf {
    struct Section {
        std::string name;
        /** Region in the memory of the process */
        Region region;
    };

    struct Symbol {
        /** Name as it is in the file */
        std::string name;
        /** Readable name for C++ symbols, otherwise the same as name */
        std::string demangled;
        /** Absolute address in the memory of the process */
        uint64_t address{0};
        uint64_t size{0};
        bool isFunction{false};
    };

    /**
     * @brief The file that an ELF map was loaded from
     * Section names and most symbols are not loaded into memory, so they have to be read from the file. The file may
     * have been replaced since the process started (e.g. by an update), so it is compared with memory first.
     */
    class ElfFile {
        ElfMap m_map;
        std::shared_ptr<const int> m_fd;
        uint64_t m_size{0};
        std::vector<Elf_(Shdr)> m_headers;
        std::vector<Section> m_sections;

        std::vector<char> read(uint64_t offset, uint64_t size) const;
        void checkSameFile() const;
        void readSections();
    public:
        /** @throws std::runtime_error if the file can't be used, with the reason */
        explicit ElfFile(const ElfMap& map);

        /** Get all sections that are loaded into memory */
        const std::vector<Section>& sections() const { return m_sections; }

        /** Get a section by name in any case, with or without the leading dot. Invalid if not found */
        Region getSection(std::string_view name) const;

        /** Get the section that contains an absolute address. Invalid if there isn't one */
        Region getSectionAt(uint64_t address) const;

        /**
         * Get all functions and variables that are defined in the file, sorted by address
         * Stripped files only have the ones that are visible to other files
         * @throws std::runtime_error if the symbol tables are invalid
         */
        std::vector<Symbol> symbols() const;
    };
} // namespace fatigue::elf
