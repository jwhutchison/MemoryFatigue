#include <algorithm>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <optional>
#include <stdexcept>
#include <string>
#include <tclap/CmdLine.h>
#include <unistd.h>
#include "fatigue.hpp"

using namespace fatigue;

// Exit codes are documented in the README, don't change them

enum class ExitCode : int {
    Ok = 0,
    Error = 1,
    Usage = 2,
    ProcessNotFound = 3,
    AttachFailed = 4,
    NotFound = 5,
    Ambiguous = 6,
    Mismatch = 7,
    Memory = 8,
    Cancelled = 9,
};

const char* toString(ExitCode code)
{
    switch (code) {
        case ExitCode::Ok: return "ok";
        case ExitCode::Error: break;
        case ExitCode::Usage: return "usage";
        case ExitCode::ProcessNotFound: return "process_not_found";
        case ExitCode::AttachFailed: return "attach_failed";
        case ExitCode::NotFound: return "not_found";
        case ExitCode::Ambiguous: return "ambiguous";
        case ExitCode::Mismatch: return "mismatch";
        case ExitCode::Memory: return "memory";
        case ExitCode::Cancelled: return "cancelled";
    }
    return "error";
}

/** Stop with an exit code */
class CliError : public std::runtime_error {
public:
    ExitCode code;
    CliError(ExitCode code, const std::string& message) : std::runtime_error(message), code(code) {}
};

// Define and parse command line arguments

/** Parse a decimal or hex (0x) number, throws if there is anything else in the string */
long long parseNumber(const std::string& str)
{
    std::string digits = str.starts_with('-') ? str.substr(1) : str;
    bool isHex = digits.starts_with("0x") || digits.starts_with("0X");
    size_t end = 0;
    long long number = std::stoll(str, &end, isHex ? 16 : 10);
    if (end != str.size()) throw std::invalid_argument("not a number");
    return number;
}

struct options {
    int pid = -1;
    std::string cmdline;
    std::string statusName;
    std::string map;
    std::string showMaps;
    std::string showSymbols;
    bool showSections = false;

    std::string section = ".text";
    long long address = -1;
    std::string pattern;
    std::string symbol;
    int offset = 0;
    int match = 0; // starts at 1, 0 if not specified
    int read = -1;
    std::string expect;
    std::string patch;
    std::string undo;
    std::string apply;

    bool dryRun = false;
    bool interactive = false;
    bool yes = false;
    bool json = false;
    bool noUndo = false;
    bool verbose = false;
    bool ptrace = false;
    int timeout = -1;
    int delay = -1;
};

options parseArgs(int argc, char* args[])
{
    auto require = [](bool ok, const std::string& message) {
        if (!ok) throw CliError(ExitCode::Usage, message);
    };

    try {
        // Define the command line parser
        TCLAP::CmdLine cmd("Memory Fatigue: find, read and patch the memory of a process", ' ', FATIGUE_VERSION);
        cmd.setExceptionHandling(false); // so that errors can be reported as JSON

        // Process options
        TCLAP::ValueArg<int> pidArg("p", "pid", "Use a specific process PID", false, -1, "int", cmd);
        TCLAP::ValueArg<std::string> cmdlineArg("c", "cmdline", "Find a process by cmdline (whole or part)", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> statusNameArg("s", "status", "Find a process by status name", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> mapArg("m", "map", "Find the process map by name (whole or part, if different from status name)", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> showMapsArg("", "show-maps", "List all process maps; filter by name, 'file', 'all'", false, "", "string", cmd);

        TCLAP::SwitchArg showSectionsArg("", "show-sections", "List the sections of the map", cmd);
        TCLAP::ValueArg<std::string> showSymbolsArg("", "show-symbols", "List functions and variables of the map with names that contain this text (ELF only)", false, "", "string", cmd);

        // Location options
        TCLAP::ValueArg<std::string> sectionArg("", "section", "Section name to search for pattern (default '.text'); 'loaded' for all sections of an ELF file", false, ".text", "string", cmd);
        TCLAP::ValueArg<std::string> addressArg("", "address", "Address relative to the start of the section, decimal or 0x hex (skip pattern search)", false, "", "int", cmd);
        TCLAP::ValueArg<std::string> patternArg("", "pattern", "Pattern to search for in section", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> symbolArg("", "symbol", "Function or variable to use as the location, optionally with an offset, e.g. 'main+0x10' (ELF only)", false, "", "string", cmd);
        TCLAP::ValueArg<int> matchArg("", "match", "Which match to use if there is more than one for the pattern or symbol, starting at 1 (required to patch)", false, 0, "int", cmd);
        TCLAP::ValueArg<std::string> offsetArg("", "offset", "Offset from pattern or symbol to patch, decimal or 0x hex (default 0)", false, "0", "int", cmd);

        // Actions
        TCLAP::ValueArg<int> readArg("", "read", "Read and display a number of bytes at offset", false, -1, "int", cmd);
        TCLAP::ValueArg<std::string> expectArg("", "expect", "Only patch if these bytes are there now (wildcards allowed)", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> patchArg("", "patch", "Patch to apply at offset", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> undoArg("", "undo", "Undo a patch, using the undo file that was saved for it", false, "", "file", cmd);

        TCLAP::ValueArg<std::string> applyArg("", "apply", "Apply all of the patches in a patch file", false, "", "file", cmd);

        // Flags
        TCLAP::SwitchArg dryRunArg("d", "dry-run", "Dry run, don't apply patches", cmd);
        TCLAP::SwitchArg interactiveArg("i", "interactive", "Interactive mode, prompt before applying patches", cmd);
        TCLAP::SwitchArg yesArg("y", "yes", "Don't ask for confirmation", cmd);
        TCLAP::SwitchArg jsonArg("j", "json", "Output a single JSON object (never asks for confirmation)", cmd);
        TCLAP::SwitchArg noUndoArg("", "no-undo", "Don't save an undo file when patching", cmd);
        TCLAP::SwitchArg verboseArg("v", "verbose", "Verbose output", cmd);
        TCLAP::SwitchArg ptraceArg("P", "ptrace", "Use PTRACE for memory access", cmd);
        TCLAP::ValueArg<int> timeoutArg("T", "timeout", "Seconds to wait for process to start", false, 30, "int", cmd);
        TCLAP::ValueArg<int> delayArg("D", "delay", "Milliseconds to wait after process starts (increase if errors on start; default 0 with --pid)", false, 1000, "int", cmd);

        cmd.parse(argc, args);

        options opts;

        opts.dryRun = dryRunArg.getValue();
        opts.interactive = interactiveArg.getValue();
        opts.yes = yesArg.getValue();
        opts.json = jsonArg.getValue();
        opts.noUndo = noUndoArg.getValue();
        opts.verbose = verboseArg.getValue();
        opts.ptrace = ptraceArg.getValue();
        opts.timeout = timeoutArg.getValue();
        // A process that already has a known PID doesn't need time to start
        opts.delay = pidArg.isSet() && !delayArg.isSet() ? 0 : delayArg.getValue();

        require(opts.timeout >= 0 && opts.delay >= 0, "Timeout and delay can't be negative");
        require(!opts.interactive || (!opts.yes && !opts.json), "Interactive can't be used with yes or json");

        // Undo files contain everything else
        opts.undo = undoArg.getValue();
        if (undoArg.isSet()) {
            require(!opts.undo.empty(), "Undo needs a file");
            for (TCLAP::Arg* arg : std::initializer_list<TCLAP::Arg*>{
                &pidArg, &cmdlineArg, &statusNameArg, &mapArg, &showMapsArg, &showSectionsArg, &showSymbolsArg,
                &sectionArg, &addressArg, &patternArg, &symbolArg,
                &matchArg, &offsetArg, &readArg, &expectArg, &patchArg, &applyArg, &noUndoArg
            }) {
                require(!arg->isSet(), std::format("Undo can't be used with {}", arg->getName()));
            }
            opts.verbose = opts.verbose || opts.interactive || opts.dryRun;
            return opts;
        }

        // Process opts
        opts.pid = pidArg.getValue();
        opts.cmdline = cmdlineArg.getValue();
        opts.statusName = statusNameArg.getValue();
        opts.map = mapArg.getValue();

        const int processArgs = (opts.pid > 0) + !opts.cmdline.empty() + !opts.statusName.empty();
        // Patch files contain everything else, but the process can be overridden
        opts.apply = applyArg.getValue();
        if (applyArg.isSet()) {
            require(!opts.apply.empty(), "Apply needs a file");
            require(processArgs <= 1, "Only one of PID, status, or cmdline can be specified");
            for (TCLAP::Arg* arg : std::initializer_list<TCLAP::Arg*>{
                &showMapsArg, &showSectionsArg, &showSymbolsArg, &sectionArg, &addressArg, &patternArg, &symbolArg,
                &matchArg, &offsetArg, &readArg, &expectArg, &patchArg
            }) {
                require(!arg->isSet(), std::format("Apply can't be used with {}", arg->getName()));
            }
            opts.verbose = opts.verbose || opts.interactive || opts.dryRun;
            return opts;
        }

        require(processArgs > 0, "At least one of PID, status, or cmdline must be specified");
        require(processArgs == 1, "Only one of PID, status, or cmdline can be specified");

        opts.showMaps = string::toLower(showMapsArg.getValue());
        opts.showSections = showSectionsArg.getValue();
        opts.showSymbols = string::toLower(showSymbolsArg.getValue());
        require(!showSymbolsArg.isSet() || !opts.showSymbols.empty(), "Show symbols needs some text to search for");

        const int locations = patternArg.isSet() + addressArg.isSet() + symbolArg.isSet();
        const int lists = showMapsArg.isSet() + showSectionsArg.isSet() + showSymbolsArg.isSet();
        require(lists <= 1, "Only one list can be shown");
        require(lists == 0 || locations == 0, "Lists can't be combined with a location");

        // Locate and Action opts
        opts.section = string::toLower(sectionArg.getValue());
        opts.pattern = string::trim(patternArg.getValue());
        opts.symbol = symbolArg.getValue();
        opts.match = matchArg.getValue();
        opts.expect = expectArg.getValue();
        opts.patch = patchArg.getValue();
        opts.read = readArg.getValue();

        try {
            if (addressArg.isSet()) opts.address = parseNumber(addressArg.getValue());
            if (addressArg.isSet() && opts.address < 0) throw std::out_of_range("negative");
        } catch (const std::logic_error&) {
            require(false, "Address must be a positive number (decimal or 0x hex)");
        }

        try {
            long long offset = parseNumber(offsetArg.getValue());
            if (offset != static_cast<int>(offset)) throw std::out_of_range("too large");
            opts.offset = offset;
        } catch (const std::logic_error&) {
            require(false, "Offset must be a number (decimal or 0x hex)");
        }

        require(!readArg.isSet() || opts.read > 0, "Read must be at least 1 byte");
        require(locations <= 1, "Only one of pattern, symbol and address can be used");
        require(!symbolArg.isSet() || !opts.symbol.empty(), "Symbol can't be empty");
        require(!symbolArg.isSet() || !sectionArg.isSet(), "Section can't be used with symbol");
        require(!readArg.isSet() || !patchArg.isSet(), "Read and patch cannot both be used");
        require(locations == 1 || (!readArg.isSet() && !patchArg.isSet()), "Read and patch need a pattern, symbol or address");
        require(!patternArg.isSet() || !opts.section.empty(), "Section must be specified when using pattern");
        require(!patternArg.isSet() || hex::isValid(opts.pattern), "Pattern must be a valid hex string (wildcards allowed)");
        require(!opts.pattern.starts_with('?'), "Pattern can't start with a wildcard");
        require(!patchArg.isSet() || hex::isValid(opts.patch, true), "Patch must be a valid hex string");
        require(!expectArg.isSet() || hex::isValid(opts.expect), "Expect must be a valid hex string (wildcards allowed)");
        require(!expectArg.isSet() || patchArg.isSet(), "Expect can only be used with patch");
        require(!matchArg.isSet() || ((patternArg.isSet() || symbolArg.isSet()) && opts.match >= 1), "Match must be at least 1, and needs a pattern or symbol");

        // Some options require verbose to make any sense
        if (opts.interactive || opts.dryRun || opts.read >= 0 || opts.patch.empty()) {
            opts.verbose = true;
        }

        return opts;
    } catch (const TCLAP::ArgException &e) {
        throw CliError(ExitCode::Usage, std::format("{} {}", e.error(), e.argId()));
    }
}

/** Ask to continue, and stop if the answer isn't yes */
void confirm(const options& opts)
{
    if (opts.yes) return;
    if (opts.json) throw CliError(ExitCode::Cancelled, "This needs confirmation, use --yes to continue");

    std::cout << "Continue? [y/N] " << std::flush;
    std::string yn;
    std::getline(std::cin, yn);

    if (yn.empty() || (yn[0] != 'y' && yn[0] != 'Y')) throw CliError(ExitCode::Cancelled, "Cancelled");
}

// Helpers

/** Attach, or stop with the reason */
void attach(pid_t pid)
{
    std::string error;
    if (!proc::attach(pid, &error)) throw CliError(ExitCode::AttachFailed, error);
}

std::string toHexAddress(uint64_t address) { return std::format("{:#x}", address); }

std::vector<uint8_t> readBytes(const Region& region, ssize_t offset, size_t size)
{
    std::vector<uint8_t> data(size);
    data.resize(std::max<ssize_t>(region.read(offset, data.data(), size), 0));
    return data;
}

// Undo

/** Save what is needed to undo patches, before applying them. Returns the path of the file. */
std::string saveUndoFile(const std::vector<Patch>& patches, const std::string& processName)
{
    const pid_t pid = patches.front().region().pid;

    PatchFile file;
    file.name = std::format("Undo {} patch(es) in process {}", patches.size(), pid);
    file.process.pid = pid;
    file.process.startTime = proc::getStartTime(pid);
    file.process.bootId = proc::getBootId();

    for (auto& patch : patches) {
        PatchFile::Entry entry;
        entry.absolute = patch.region().start + patch.patchAddress();
        entry.expect = hex::toPrettyHex(patch.patch().data(), patch.patch().size());
        entry.patch = hex::toPrettyHex(patch.original().data(), patch.original().size());
        file.patches.push_back(entry);
    }
    const std::string text = file.toString();

    // XDG state directory, for data that should persist but isn't important enough to back up
    const char* state = getenv("XDG_STATE_HOME");
    const char* home = getenv("HOME");
    std::filesystem::path dir;
    if (state && state[0] == '/') dir = state;
    else if (home && home[0] == '/') dir = std::filesystem::path(home) / ".local/state";
    else throw CliError(ExitCode::Error, "No place to save the undo file, set HOME or use --no-undo");
    dir /= "fatigue/undo";

    std::error_code error;
    std::filesystem::create_directories(dir, error);

    std::string safeName = processName;
    for (char& ch : safeName) if (!isalnum(static_cast<unsigned char>(ch)) && ch != '-') ch = '_';
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const std::string path = dir / std::format("{}-{}-{}.mfpatch", safeName, pid, std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());

    // Only readable by the owner, because it contains memory from another process; never overwrites a file
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool ok = fd >= 0 && write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
    const int reason = errno;
    if (fd >= 0) ok = close(fd) == 0 && ok;
    if (!ok) throw CliError(ExitCode::Error, std::format("Could not save undo file {}: {} (use --no-undo to patch without one)", path, strerror(reason)));

    return path;
}

void runUndo(const options& opts, json::Object& result)
{
    result.add("action", "undo");

    PatchFile file;
    try {
        file = PatchFile::load(opts.undo);
    } catch (const std::exception& e) {
        throw CliError(ExitCode::Error, std::format("Invalid undo file: {}", e.what()));
    }
    if (!file.process.isExact()) throw CliError(ExitCode::Error, "This is a patch file, not an undo file");

    const pid_t pid = *file.process.pid;
    auto checkProcess = [&] {
        if (file.process.bootId != proc::getBootId() || file.process.startTime != proc::getStartTime(pid))
            throw CliError(ExitCode::ProcessNotFound, std::format("The patched process ({}) is gone, there is nothing to undo", pid));
    };

    checkProcess();
    attach(pid);
    checkProcess(); // it can't go away anymore, but it could have between checking and attaching

    // Newest first, and check everything before changing anything
    std::vector<Patch> patches;
    json::Array changes;
    for (auto it = file.patches.rbegin(); it != file.patches.rend(); ++it) {
        const std::vector<uint8_t> bytes = hex::parse(it->patch);
        Patch patch(Region(pid, *it->absolute, *it->absolute + bytes.size(), "undo"), uintptr_t(0), bytes);
        if (!patch.isValid()) throw CliError(ExitCode::Memory, std::format("Can't read {:#x}", *it->absolute));

        if (!hex::matches(patch.original(), it->expect)) {
            throw CliError(ExitCode::Mismatch, std::format(
                "The bytes at {:#x} have changed since they were patched, not undoing\n  Expected: {}\n  Found:    {}",
                *it->absolute, it->expect, hex::toPrettyHex(patch.original().data(), patch.original().size())
            ));
        }
        changes.add(json::Object()
            .add("address", toHexAddress(*it->absolute))
            .add("original", hex::toHex(patch.original().data(), patch.original().size()))
            .add("patch", hex::toHex(bytes.data(), bytes.size())));
        logInfo(std::format("{:#x}: {} -> {}", *it->absolute,
            hex::toPrettyHex(patch.original().data(), patch.original().size()), hex::toPrettyHex(bytes.data(), bytes.size())));
        patches.push_back(patch);
    }

    result.add("pid", int64_t(pid)).add("changes", changes).add("dryRun", opts.dryRun);
    if (opts.dryRun) {
        logInfo("Dry run, exiting");
        return;
    }
    if (opts.interactive) confirm(opts);

    for (auto& patch : patches) {
        if (!patch.apply()) throw CliError(ExitCode::Memory, "Failed to undo patch");
    }
    logInfo("Patch undone");
}

// Actions

void showMaps(const options& opts, pid_t pid, json::Object& result)
{
    result.add("action", "show-maps");

    if (opts.showMaps == "all") {
        logInfo("Dumping all process maps, good luck!");
        if (!opts.json) confirm(opts);
    } else if (opts.showMaps == "file") {
        logInfo("Dumping process maps that are real files");
    } else {
        logInfo(std::format("Dumping process maps that contain '{}'", opts.showMaps));
    }

    json::Array maps;
    for (auto &map : proc::getMaps(pid)) {
        if (
            opts.showMaps != "all"
            && !(opts.showMaps == "file" && map.isFile())
            && !string::toLower(map.name).contains(opts.showMaps)
        ) continue;

        if (opts.json) {
            maps.add(json::Object()
                .add("start", toHexAddress(map.start))
                .add("end", toHexAddress(map.end))
                .add("perms", map.perms)
                .add("offset", toHexAddress(map.offset))
                .add("name", map.name));
            continue;
        }

        std::cout
            << Color::Dim << std::format("{:#x}", map.start) << Color::Reset << "-"
            << Color::Dim << std::format("{:#x}", map.end) << Color::Reset << " ";

        if (map.isRead()) std::cout << Color::Green << "r" << Color::Reset;
        else std::cout << Color::Dim << "-" << Color::Reset;

        if (map.isWrite()) std::cout << Color::Yellow << "w" << Color::Reset;
        else std::cout << Color::Dim << "-" << Color::Reset;

        if (map.isExec()) std::cout << Color::Cyan << "x" << Color::Reset;
        else std::cout << Color::Dim << "-" << Color::Reset;

        if (map.isPrivate()) std::cout << Color::Red << "p" << Color::Reset;
        else std::cout << Color::Dim << "s" << Color::Reset;

        std::cout << " "
            << Color::Blue << std::format("{:#x}", map.offset) << Color::Reset << " "
            << map.name << std::endl;
    }
    result.add("maps", maps);
}

struct Target {
    pid_t pid;
    std::string statusName;
    /** Used to find the map, if the names the process has don't match */
    std::string processName;
};

proc::Map findMap(const options& opts, const Target& target)
{
    proc::Map map = opts.map.empty()
        ? proc::findMainMap(target.pid, target.processName)
        : proc::findMap(target.pid, opts.map);

    if (!map.isValid()) throw CliError(ExitCode::NotFound, "Failed to find map");
    return map;
}

pe::PeMap openPe(proc::Map& map)
{
    pe::PeMap peMap(map);
    if (!peMap.isValid()) throw CliError(ExitCode::NotFound, "Failed to read PE headers");
    return peMap;
}

elf::ElfMap openElf(proc::Map& map)
{
    if (!elf::isValidElf(map)) throw CliError(ExitCode::NotFound, std::format("{} is not an ELF file", map.name));
    elf::ElfMap elfMap(map);
    if (elfMap.segments().empty()) throw CliError(ExitCode::NotFound, "Failed to read ELF headers (only 64-bit is supported)");
    return elfMap;
}

elf::ElfFile openElfFile(const elf::ElfMap& map)
{
    try {
        return elf::ElfFile(map);
    } catch (const std::runtime_error& e) {
        throw CliError(ExitCode::NotFound, std::format("{}. Sections and symbols are not available, only --section loaded", e.what()));
    }
}

/** Find the section to work in. Sets isElf if patching it is experimental. */
Region findSection(const options& opts, const Target& target, bool& isElf)
{
    proc::Map map = findMap(opts, target);
    Region section;

    if ((opts.section == "map" || opts.section == "header") && opts.address >= 0 && opts.read >= 0) {
        // Allow reading the process map directly (useful for checking headers)
        section = map;
    } else if (pe::isValidPE(map)) {
        section = openPe(map).getSection(opts.section);
    } else if (elf::isValidElf(map)) {
        isElf = true;
        elf::ElfMap elfMap = openElf(map);
        section = opts.section == "loaded" ? elfMap.getLoadedRegion() : openElfFile(elfMap).getSection(opts.section);
    } else {
        throw CliError(ExitCode::NotFound, "Failed to read PE or ELF headers");
    }

    if (!section.isValid()) throw CliError(ExitCode::NotFound, std::format("Failed to find section '{}'", opts.section));
    return section;
}

void showSections(const options& opts, const Target& target, json::Object& result)
{
    result.add("action", "show-sections");
    proc::Map map = findMap(opts, target);

    std::vector<Region> regions;
    if (pe::isValidPE(map)) {
        regions = openPe(map).getSections();
    } else {
        const elf::ElfFile file = openElfFile(openElf(map));
        for (auto& section : file.sections()) regions.push_back(section.region);
    }

    json::Array sections;
    for (auto& region : regions) {
        sections.add(json::Object()
            .add("name", region.name)
            .add("start", toHexAddress(region.start))
            .add("end", toHexAddress(region.end)));
        if (!opts.json) std::cout << std::format("{:#x}-{:#x} {}", region.start, region.end, region.name) << std::endl;
    }
    result.add("map", map.name).add("sections", sections);
}

json::Object describeSymbol(const elf::Symbol& symbol, const Region& section)
{
    json::Object out;
    out.add("name", symbol.name);
    if (symbol.demangled != symbol.name) out.add("demangled", symbol.demangled);
    return out
        .add("type", symbol.isFunction ? "function" : "variable")
        .add("address", toHexAddress(symbol.address))
        .add("size", int64_t(symbol.size))
        .add("section", section.name);
}

const size_t MAX_SHOWN = 100;

void showSymbols(const options& opts, const Target& target, json::Object& result)
{
    result.add("action", "show-symbols");
    proc::Map map = findMap(opts, target);
    const elf::ElfFile file = openElfFile(openElf(map));

    json::Array symbols;
    size_t count = 0;
    for (auto& symbol : file.symbols()) {
        if (!string::toLower(symbol.name).contains(opts.showSymbols) && !string::toLower(symbol.demangled).contains(opts.showSymbols)) continue;
        if (++count > MAX_SHOWN) continue;
        const Region section = file.getSectionAt(symbol.address);
        symbols.add(describeSymbol(symbol, section));
        if (!opts.json) std::cout << std::format("{:#x} {:6} {:12} {}", symbol.address, symbol.size, section.name, symbol.demangled) << std::endl;
    }
    if (count > MAX_SHOWN) logInfo(std::format("... {} more, use a longer name", count - MAX_SHOWN));
    result.add("map", map.name).add("symbolCount", int64_t(count)).add("symbols", symbols);
    if (count == 0) throw CliError(ExitCode::NotFound, std::format("No symbols found that contain '{}'", opts.showSymbols));
}

/** Find a symbol, with an optional offset like name+0x10 */
Patch locateSymbol(const options& opts, const Target& target, bool& isElf, json::Object& result)
{
    proc::Map map = findMap(opts, target);
    const elf::ElfFile file = openElfFile(openElf(map));
    isElf = true;

    // Names can contain a + themselves, e.g. operator+
    std::string name = opts.symbol;
    long long offset = opts.offset;
    const size_t plus = name.rfind('+');
    if (plus != std::string::npos && plus > 0 && plus + 1 < name.size() && isdigit(static_cast<unsigned char>(name[plus + 1]))) {
        try {
            const long long extra = parseNumber(name.substr(plus + 1));
            if (extra > INT32_MAX) throw std::out_of_range("too large");
            offset += extra;
            name.resize(plus);
        } catch (const std::logic_error&) {
            throw CliError(ExitCode::Usage, std::format("Invalid offset in symbol '{}'", opts.symbol));
        }
    }

    // Different names for the same address are the same match
    std::vector<elf::Symbol> found;
    for (auto& symbol : file.symbols()) {
        if (symbol.name != name && symbol.demangled != name) continue;
        if (found.empty() || found.back().address != symbol.address) found.push_back(symbol);
    }

    json::Array symbols;
    for (size_t i = 0; i < found.size() && i < MAX_SHOWN; i++) symbols.add(describeSymbol(found[i], file.getSectionAt(found[i].address)));
    result.add("matchCount", int64_t(found.size())).add("symbols", symbols);

    if (found.empty()) throw CliError(ExitCode::NotFound, std::format("Symbol '{}' not found, it may have been stripped (see --show-symbols)", name));
    if (opts.match > 0 && static_cast<size_t>(opts.match) > found.size())
        throw CliError(ExitCode::NotFound, std::format("There is no match {}, the symbol was found {} time(s)", opts.match, found.size()));
    if (opts.match == 0 && found.size() > 1 && !opts.patch.empty())
        throw CliError(ExitCode::Ambiguous, std::format("There are {} symbols named '{}', not patching. Use --match to choose one", found.size(), name));

    const elf::Symbol& symbol = found[opts.match > 0 ? opts.match - 1 : 0];
    const Region section = file.getSectionAt(symbol.address);
    const long long address = static_cast<long long>(symbol.address - section.start) + offset;
    if (address < 0 || static_cast<size_t>(address) >= section.size())
        throw CliError(ExitCode::Memory, std::format("'{}' is outside of section {}", opts.symbol, section.name));

    logInfo(std::format("Symbol {} at {:#x} in {}", symbol.demangled, symbol.address, section.name));
    return Patch(section, static_cast<uintptr_t>(address), opts.patch);
}

/** Report where the pattern was found, and choose which match to use */
void selectMatch(const options& opts, Patch& patch, json::Object& result)
{
    const std::vector<uintptr_t> matches = patch.matches();

    json::Array shown;
    for (size_t i = 0; i < matches.size() && i < MAX_SHOWN; i++) shown.add(toHexAddress(matches[i]));
    result.add("matchCount", int64_t(matches.size())).add("matches", shown);

    if (matches.empty()) throw CliError(ExitCode::NotFound, "Pattern not found");

    if (opts.match > 0) {
        if (static_cast<size_t>(opts.match) > matches.size())
            throw CliError(ExitCode::NotFound, std::format("There is no match {}, the pattern was found {} time(s)", opts.match, matches.size()));
        patch.select(opts.match - 1);
    } else if (matches.size() > 1 && !opts.patch.empty()) {
        throw CliError(ExitCode::Ambiguous, std::format(
            "The pattern was found {} times, not patching. Use a longer pattern, or --match to choose one", matches.size()));
    }
}

void runRead(const options& opts, const Patch& patch, json::Object& result)
{
    // Use the patch address, so that offset applies to a pattern
    const uintptr_t address = patch.patchAddress();
    const std::vector<uint8_t> data = readBytes(patch.region(), address, opts.read);

    result.add("size", int64_t(data.size())).add("bytes", hex::toHex(data.data(), data.size()));
    logInfo(std::format(
        "Read {} bytes in region {}\n{}",
        data.size(), patch.region().toString(), hex::dump(data.data(), data.size(), address)
    ));

    if (data.size() != static_cast<size_t>(opts.read)) {
        throw CliError(ExitCode::Memory, std::format(
            "Only {} of {} bytes at {:#x} are readable in {}", data.size(), opts.read, address, patch.region().toString()));
    }
}

/** Check that a patch can be applied, without changing anything */
void checkPatch(const options& opts, const Patch& patch, json::Object& result)
{
    if (!patch.isValid()) throw CliError(ExitCode::Memory, std::format("Can't patch {:#x}, it is not fully readable", patch.patchAddress()));

    logInfo(patch.dump());
    result
        .add("original", hex::toHex(patch.original().data(), patch.original().size()))
        .add("patch", hex::toHex(patch.patch().data(), patch.patch().size()));

    if (!opts.expect.empty()) {
        const std::vector<uint8_t> found = readBytes(patch.region(), patch.patchAddress(), hex::split(opts.expect).size());
        if (!hex::matches(found, opts.expect)) {
            throw CliError(ExitCode::Mismatch, std::format(
                "Expected different bytes at {:#x}, not patching\n  Expected: {}\n  Found:    {}",
                patch.patchAddress(), hex::prettify(opts.expect), hex::toPrettyHex(found.data(), found.size())
            ));
        }
    }
}

/** Apply every patch, or none of them if one fails */
void applyPatches(const options& opts, std::vector<Patch>& patches, bool isElf, const std::string& statusName, json::Object& result)
{
    result.add("dryRun", opts.dryRun);
    if (opts.dryRun) {
        logInfo("Dry run, exiting");
        return;
    }

    if (isElf && !opts.yes) {
        logWarning("Patching ELF memory regions is experimental and may cause crashes or data corruption!");
        confirm(opts);
    } else if (opts.interactive) {
        confirm(opts);
    }

    // Save first, so that there is no moment where a patch is applied and can't be undone
    std::string undoFile;
    if (!opts.noUndo) undoFile = saveUndoFile(patches, statusName);

    // Failed writes are logged
    auto attempt = [](auto action) {
        try { return action(); } catch (const std::runtime_error&) { return false; }
    };

    for (size_t i = 0; i < patches.size(); i++) {
        if (attempt([&] { return patches[i].apply(); })) {
            logInfo(std::format("Patch applied\n{}", patches[i].dumpPatch()));
            continue;
        }

        bool restored = true;
        for (size_t j = i; j-- > 0;) restored = attempt([&] { return patches[j].restore(); }) && restored;

        if (!restored) throw CliError(ExitCode::Memory, "Failed to apply patch, and FAILED TO RESTORE the ones before it. The process may be unstable");
        std::error_code error;
        if (!undoFile.empty()) std::filesystem::remove(undoFile, error); // we just made it, and nothing changed
        throw CliError(ExitCode::Memory, patches.size() > 1 ? "Failed to apply patch, nothing was changed" : "Failed to apply patch");
    }

    if (!undoFile.empty()) {
        result.add("undoFile", undoFile);
        if (!opts.json) std::cout << std::format("To undo: fatigue --undo '{}'", undoFile) << std::endl;
    }
}

Target findProcess(const options& opts, json::Object& result)
{
    const pid_t pid = proc::waitForProcess([&opts]() {
        if (opts.pid > 0) return opts.pid;
        if (!opts.statusName.empty()) return proc::getProcessIdByStatusName(opts.statusName);
        return proc::getProcessIdByCmdlineContains(opts.cmdline);
    }, opts.timeout);

    if (pid <= 0) throw CliError(ExitCode::ProcessNotFound, std::format("Failed to find process '{}'", opts.statusName + opts.cmdline));
    if (!std::filesystem::exists(std::format("/proc/{}", pid)))
        throw CliError(ExitCode::ProcessNotFound, std::format("Process {} does not exist", pid));

    const std::string statusName = proc::getStatusName(pid);
    const std::string cmdline = proc::getCmdline(pid);

    logInfo(std::format("Process ID:  {}", pid));
    logInfo(std::format("Status Name: {}", statusName));
    logInfo(std::format("Cmdline:     {}\n", cmdline));
    result.add("process", json::Object().add("pid", int64_t(pid)).add("name", statusName).add("cmdline", cmdline));

    return {pid, statusName, opts.pid > 0 ? statusName : opts.statusName + opts.cmdline};
}

/** Delay to allow the process to start, and attach to it */
void attachToTarget(const options& opts, const Target& target)
{
    proc::wait(opts.delay);
    attach(target.pid);
    logInfo(std::format("Found and attached to {} ({})", target.processName, target.pid));
}

/** Find the section and location that the options describe */
Patch locate(const options& opts, const Target& target, bool& isElf, json::Object& result)
{
    Patch patch;
    if (!opts.symbol.empty()) {
        patch = locateSymbol(opts, target, isElf, result);
    } else {
        const Region section = findSection(opts, target, isElf);
        if (opts.address >= 0) {
            // Don't create the patch if the address is wrong, it would be reported as a failed read
            if (static_cast<size_t>(opts.address) >= section.size())
                throw CliError(ExitCode::Memory, std::format("Address {:#x} is past the end of region {}", opts.address, section.toString()));
            patch = Patch(section, opts.address, opts.patch);
        } else {
            patch = Patch(section, opts.pattern, opts.offset, opts.patch);
            selectMatch(opts, patch, result);
        }
    }

    const Region section = patch.region();
    result.add("region", json::Object()
        .add("name", section.name)
        .add("start", toHexAddress(section.start))
        .add("end", toHexAddress(section.end)));

    // Offset is relative to the region, address is absolute
    result
        .add("offset", toHexAddress(patch.patchAddress()))
        .add("address", toHexAddress(section.start + patch.patchAddress()));
    return patch;
}

void runApply(options opts, json::Object& result)
{
    result.add("action", "apply");

    PatchFile file;
    try {
        file = PatchFile::load(opts.apply);
    } catch (const std::exception& e) {
        throw CliError(ExitCode::Error, std::format("Invalid patch file: {}", e.what()));
    }
    if (file.process.isExact()) throw CliError(ExitCode::Error, "This is an undo file, use --undo");
    result.add("name", file.name);

    if (opts.pid <= 0 && opts.statusName.empty() && opts.cmdline.empty()) {
        opts.statusName = file.process.status;
        opts.cmdline = file.process.cmdline;
    }
    if (opts.map.empty()) opts.map = file.process.map;

    if (!file.name.empty()) logInfo(std::format("Applying {}", file.name));
    const Target target = findProcess(opts, result);
    attachToTarget(opts, target);

    // Check everything before changing anything
    std::vector<Patch> patches;
    std::vector<std::string> names;
    json::Array results;
    bool isElf = false;

    for (auto& entry : file.patches) {
        const std::string name = entry.name.empty() ? std::to_string(patches.size() + 1) : entry.name;
        json::Object entryResult;
        entryResult.add("name", name);

        options entryOpts = opts;
        if (!entry.section.empty()) entryOpts.section = string::toLower(entry.section);
        entryOpts.pattern = entry.pattern;
        entryOpts.symbol = entry.symbol;
        entryOpts.address = entry.address ? static_cast<long long>(*entry.address) : -1;
        entryOpts.offset = entry.offset.value_or(0);
        entryOpts.match = entry.match.value_or(0);
        entryOpts.expect = entry.expect;
        entryOpts.patch = entry.patch;

        auto fail = [&](ExitCode code, const std::string& message) {
            results.add(entryResult);
            result.add("patches", results);
            throw CliError(code, std::format("Patch {}: {}", name, message));
        };

        try {
            logInfo(std::format("Patch {}", name));
            const Patch patch = locate(entryOpts, target, isElf, entryResult);
            checkPatch(entryOpts, patch, entryResult);

            // The original bytes of one would depend on the other, so they couldn't be undone reliably
            const uint64_t start = patch.region().start + patch.patchAddress();
            for (size_t i = 0; i < patches.size(); i++) {
                const uint64_t otherStart = patches[i].region().start + patches[i].patchAddress();
                if (start < otherStart + patches[i].patch().size() && otherStart < start + patch.patch().size())
                    throw CliError(ExitCode::Error, std::format("overlaps with patch {}", names[i]));
            }
            patches.push_back(patch);
            names.push_back(name);
        } catch (const CliError& e) {
            fail(e.code, e.what());
        } catch (const std::exception& e) {
            fail(ExitCode::Memory, e.what());
        }
        results.add(entryResult);
    }

    result.add("patches", results);
    applyPatches(opts, patches, isElf, target.statusName, result);
}

void run(const options& opts, json::Object& result)
{
    if (opts.ptrace) logInfo("Using PTRACE for memory access");
    mem::setAccessMethod(opts.ptrace ? mem::AccessMethod::PTRACE : mem::AccessMethod::IO);

    if (!opts.undo.empty()) return runUndo(opts, result);
    if (!opts.apply.empty()) return runApply(opts, result);

    const Target target = findProcess(opts, result);

    if (!opts.showMaps.empty()) return showMaps(opts, target.pid, result);
    if (opts.showSections || !opts.showSymbols.empty()) {
        attachToTarget(opts, target);
        return opts.showSections ? showSections(opts, target, result) : showSymbols(opts, target, result);
    }

    // If no location, then we're done
    if (opts.address < 0 && opts.pattern.empty() && opts.symbol.empty()) {
        result.add("action", "find-process");
        logInfo("No location specified, exiting");
        return;
    }

    result.add("action", opts.read > 0 ? "read" : !opts.patch.empty() ? "patch" : "search");

    attachToTarget(opts, target);
    if (opts.interactive) confirm(opts);
    if (opts.address >= 0 && opts.offset != 0) logWarning("Ignoring offset for specified address");

    bool isElf = false;
    Patch patch = locate(opts, target, isElf, result);

    if (opts.read > 0) {
        runRead(opts, patch, result);
    } else if (!opts.patch.empty()) {
        checkPatch(opts, patch, result);
        std::vector<Patch> patches{patch};
        applyPatches(opts, patches, isElf, target.statusName, result);
    } else if (opts.pattern.empty()) {
        logInfo(std::format("Address {:#x} in region {}", patch.patchAddress(), patch.region().toString()));
    } else {
        logInfo(std::format("Pattern search in region {}\n{}", patch.region().toString(), patch.dumpPattern()));
    }
}

// Main entry point

int main(int argc, char* args[])
{
    // Needed before parsing, to report usage errors
    bool json = std::any_of(args + 1, args + argc, [](const char* arg) {
        return std::string_view(arg) == "--json" || std::string_view(arg) == "-j";
    });

    log::setLogFormat(log::LogFormat::NoLabel);
    color::setEnabled(isatty(STDOUT_FILENO) && !getenv("NO_COLOR"));

    json::Object result;
    ExitCode code = ExitCode::Ok;
    std::string error;

    // If still attached when we exit, for any reason, the kernel will detach and resume the process
    try {
        const options opts = parseArgs(argc, args);
        json = opts.json;
        // With JSON, only warnings and errors are logged, because those go to stderr
        log::setLogLevel(opts.verbose && !json ? log::LogLevel::Info : log::LogLevel::Warning);
        run(opts, result);
    } catch (const TCLAP::ExitException &e) {
        return e.getExitStatus(); // help and version
    } catch (const CliError &e) {
        code = e.code;
        error = e.what();
    } catch (const std::out_of_range &e) {
        code = ExitCode::Memory;
        error = e.what();
    } catch (const std::runtime_error &e) {
        code = ExitCode::Memory;
        error = e.what();
    } catch (const std::exception &e) {
        code = ExitCode::Error;
        error = e.what();
    }

    if (json) {
        json::Object out = result;
        out.add("ok", code == ExitCode::Ok);
        if (code != ExitCode::Ok) out.add("error", json::Object().add("code", toString(code)).add("message", error));
        std::cout << out.toString() << std::endl;
    } else if (code != ExitCode::Ok) {
        logError(error);
        if (code == ExitCode::Usage) logError("Run fatigue --help for usage");
    }

    return static_cast<int>(code);
}
