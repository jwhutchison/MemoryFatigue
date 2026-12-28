#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <cxxabi.h>
#include <fcntl.h>
#include <map>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>
#include "ElfFile.hpp"

// Files are not trusted: every offset and size that comes from one is checked by read()

namespace fatigue::elf {
    /** Copy an array of structs out of data, ignoring a partial one at the end */
    template <typename T>
    static std::vector<T> toStructs(const std::vector<char>& data)
    {
        std::vector<T> out(data.size() / sizeof(T));
        if (!out.empty()) memcpy(out.data(), data.data(), out.size() * sizeof(T));
        return out;
    }

    static std::string getString(const std::vector<char>& strings, uint64_t offset)
    {
        if (offset >= strings.size()) return "";
        return std::string(strings.data() + offset, strnlen(strings.data() + offset, strings.size() - offset));
    }

    static std::string demangle(const std::string& name)
    {
        if (!name.starts_with("_Z")) return name;
        int status = 0;
        std::unique_ptr<char, decltype(&free)> out(abi::__cxa_demangle(name.c_str(), nullptr, nullptr, &status), free);
        return status == 0 && out ? out.get() : name;
    }

    ElfFile::ElfFile(const ElfMap& map) : m_map(map)
    {
        if (!map.isValid() || map.segments().empty()) throw std::runtime_error("Invalid ELF headers");

        // Look from the root of the process, which can be different for containers (e.g. Flatpak or Steam)
        const std::string path = std::format("/proc/{}/root{}", map.pid, map.name);
        const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) throw std::runtime_error(std::format("Could not open {}: {}", map.name, strerror(errno)));
        m_fd = std::shared_ptr<const int>(new int(fd), [](const int* fd) { close(*fd); delete fd; });

        struct stat info{};
        if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) throw std::runtime_error(std::format("{} is not a file", map.name));
        m_size = info.st_size;

        checkSameFile();
        readSections();
    }

    std::vector<char> ElfFile::read(uint64_t offset, uint64_t size) const
    {
        const uint64_t maxSize = uint64_t(1) << 30; // larger than any real symbol table
        if (size > maxSize || offset > m_size || size > m_size - offset)
            throw std::runtime_error(std::format("{} has an invalid offset or size", m_map.name));

        std::vector<char> data(size);
        for (size_t total = 0; total < size;) {
            const ssize_t got = pread64(*m_fd, data.data() + total, size - total, offset + total);
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) throw std::runtime_error(std::format("Could not read {}", m_map.name));
            total += got;
        }
        return data;
    }

    void ElfFile::checkSameFile() const
    {
        auto check = [&](uint64_t fileOffset, const void* memory, size_t size) {
            if (fileOffset > m_size || size > m_size - fileOffset || memcmp(read(fileOffset, size).data(), memory, size) != 0)
                throw std::runtime_error(std::format("{} has changed since the process loaded it", m_map.name));
        };

        const ElfHeader header = m_map.header();
        const std::vector<ElfSegmentHeader> segments = m_map.segments();
        check(0, &header, sizeof(header));
        check(header.e_phoff, segments.data(), segments.size() * sizeof(ElfSegmentHeader));

        // Notes contain the build ID, which is different for every build
        for (auto& segment : segments) {
            if (segment.p_type != PT_NOTE || segment.p_filesz == 0 || segment.p_filesz > 65536) continue;
            std::vector<char> note(segment.p_filesz);
            const uint64_t address = m_map.bias() + segment.p_vaddr;
            if (Region(m_map.pid, address, address + note.size()).tryRead(0, note.data(), note.size()) != static_cast<ssize_t>(note.size())) continue;
            check(segment.p_offset, note.data(), note.size());
        }
    }

    void ElfFile::readSections()
    {
        const ElfHeader header = m_map.header();
        if (header.e_shoff == 0) return; // valid, but there are no sections
        if (header.e_shentsize != sizeof(Elf_(Shdr))) throw std::runtime_error(std::format("{} has invalid section headers", m_map.name));

        // If there are too many sections for the header, the real numbers are in the first section
        const auto first = toStructs<Elf_(Shdr)>(read(header.e_shoff, sizeof(Elf_(Shdr)))).at(0);
        const uint64_t count = header.e_shnum != 0 ? header.e_shnum : first.sh_size;
        const uint64_t namesIndex = header.e_shstrndx != SHN_XINDEX ? header.e_shstrndx : first.sh_link;
        if (count > m_size / sizeof(Elf_(Shdr)) || namesIndex >= count)
            throw std::runtime_error(std::format("{} has invalid section headers", m_map.name));

        m_headers = toStructs<Elf_(Shdr)>(read(header.e_shoff, count * sizeof(Elf_(Shdr))));
        const std::vector<char> names = read(m_headers.at(namesIndex).sh_offset, m_headers.at(namesIndex).sh_size);

        for (auto& it : m_headers) {
            const bool isLoaded = (it.sh_flags & SHF_ALLOC) && it.sh_size > 0;
            // This only describes the size for each thread, and its address overlaps with other sections
            const bool isThreadLocal = it.sh_type == SHT_NOBITS && (it.sh_flags & SHF_TLS);
            if (!isLoaded || isThreadLocal) continue;

            const std::string name = getString(names, it.sh_name);
            const uint64_t start = m_map.bias() + it.sh_addr;
            m_sections.push_back({name, Region(m_map.pid, start, start + it.sh_size, name)});
        }
    }

    Region ElfFile::getSection(std::string_view name) const
    {
        const std::string wanted = string::toLower(name);
        for (auto& section : m_sections) {
            const std::string lower = string::toLower(section.name);
            if (wanted == lower || (lower.starts_with('.') && wanted == lower.substr(1))) return section.region;
        }
        return Region();
    }

    Region ElfFile::getSectionAt(uint64_t address) const
    {
        for (auto& section : m_sections) {
            if (section.region.isValid() && section.region.contains(address)) return section.region;
        }
        return Region();
    }

    std::vector<Symbol> ElfFile::symbols() const
    {
        // The same symbol is usually in both .symtab and .dynsym
        std::map<std::pair<uint64_t, std::string>, Symbol> found;

        for (auto& table : m_headers) {
            if (table.sh_type != SHT_SYMTAB && table.sh_type != SHT_DYNSYM) continue;
            if (table.sh_link >= m_headers.size()) throw std::runtime_error(std::format("{} has an invalid symbol table", m_map.name));

            const std::vector<char> names = read(m_headers[table.sh_link].sh_offset, m_headers[table.sh_link].sh_size);
            for (auto& it : toStructs<Elf_(Sym)>(read(table.sh_offset, table.sh_size))) {
                const int type = ELF_(ST_TYPE)(it.st_info);
                // Others don't have an address in memory: thread local, files, resolved at runtime...
                if (type != STT_FUNC && type != STT_OBJECT && type != STT_NOTYPE) continue;
                if (it.st_shndx == SHN_UNDEF || it.st_shndx == SHN_ABS || it.st_shndx == SHN_COMMON) continue;

                Symbol symbol;
                symbol.name = getString(names, it.st_name);
                symbol.address = m_map.bias() + it.st_value;
                symbol.size = it.st_size;
                symbol.isFunction = type == STT_FUNC;
                if (symbol.name.empty() || !getSectionAt(symbol.address).isValid()) continue;

                symbol.demangled = demangle(symbol.name);
                found.emplace(std::pair{symbol.address, symbol.name}, symbol);
            }
        }

        std::vector<Symbol> out;
        for (auto& [key, symbol] : found) out.push_back(symbol);
        return out;
    }
} // namespace fatigue::elf
