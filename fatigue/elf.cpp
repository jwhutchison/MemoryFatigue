#include <limits>
#include "elf.hpp"

using namespace fatigue::mem::sys;

namespace fatigue::elf {
    bool isValidElf(pid_t pid, uintptr_t address) {
        std::byte header[4]{};
        if (sys::read(pid, address, &header, sizeof(header)) != sizeof(header)) return false;

        std::string magic = std::string((char*)&header[0], 4);
        return magic == ELFMAG;
    }

    bool isValidElf(proc::Map& map) {
        if (!map.isValid() || map.isAnonymous()) return false;
        return isValidElf(map.pid, map.start);
    }

    void ElfMap::init() {
        if (!proc::Map::isValid()) return;

        enforceBounds = false;

        logInfo(std::format("Initializing ELF map for {} {}", pid, name));

        // Read ELF header, and check if it's a ELF executable
        read(0, &m_header, sizeof(m_header));

        if (!isValidElf() || m_header.e_ident[EI_CLASS] != ELF_CLASS) {
            logError(std::format("Invalid ELF header for {} {}", pid, name));
            return;
        }

        // Get program headers in a single read
        // The header belongs to the process, so don't trust its entry size: it must match the struct we read into
        m_segments.resize(m_header.e_phnum);
        const std::size_t segmentsSize = sizeof(ElfSegmentHeader) * m_segments.size();
        if (
            m_segments.empty() || m_header.e_phentsize != sizeof(ElfSegmentHeader)
            || read(m_header.e_phoff, m_segments.data(), segmentsSize) != static_cast<ssize_t>(segmentsSize)
        ) {
            logError(std::format("Invalid segment headers for {} {}", pid, name));
            m_segments.clear();
            return;
        }

        // This map starts at the ELF header (file offset 0), so the segment that loads offset 0 tells us
        // where the addresses in the headers ended up
        for (auto &it : m_segments) {
            if (it.p_type == PT_LOAD && it.p_offset == 0) {
                m_bias = start - it.p_vaddr;
                return;
            }
        }
        m_bias = m_header.e_type == ET_EXEC ? 0 : start;
    }

    std::vector<Region> ElfMap::getLoaded()
    {
        std::vector<Region> regions;
        for (auto &it : m_segments) {
            if (it.p_type == PT_LOAD) {
                regions.push_back(Region(pid, m_bias + it.p_vaddr, m_bias + it.p_vaddr + it.p_memsz));
            }
        }
        return regions;

    }

    Region ElfMap::getLoadedRegion()
    {
        // Get the minimum and maximum addresses of the loaded segments, create a single region
        uintptr_t min = std::numeric_limits<uintptr_t>::max();
        uintptr_t max = 0;
        for (auto &it : m_segments) {
            if (it.p_type == PT_LOAD) {
                min = std::min<uintptr_t>(min, it.p_vaddr);
                max = std::max<uintptr_t>(max, it.p_vaddr + it.p_memsz);
            }
        }
        return min < max ? Region(pid, m_bias + min, m_bias + max, "Loaded Regions") : Region();
    }

    std::vector<Region> ElfMap::getDynamic()
    {
        std::vector<Region> regions;
        for (auto &it : m_segments) {
            if (it.p_type == PT_DYNAMIC) {
                regions.push_back(Region(pid, m_bias + it.p_vaddr, m_bias + it.p_vaddr + it.p_memsz));
            }
        }
        return regions;
    }


} // namespace fatigue::elf
