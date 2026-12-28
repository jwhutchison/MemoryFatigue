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

/** Parse a hex string or type:value, and returns hex */
std::string parseBytes(const std::string& name, const std::string& text)
{
    try {
        return value::toHex(text);
    } catch (const std::invalid_argument& e) {
        throw CliError(ExitCode::Usage, std::format("{}: {}", name, e.what()));
    }
}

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
    std::optional<uint64_t> absolute;
    std::string pattern;
    std::string symbol;
    int offset = 0;
    int match = 0; // starts at 1, 0 if not specified
    std::vector<int64_t> follow;
    int read = -1;
    std::optional<value::Type> readAs;
    int count = 1;
    std::string scan;
    std::string results;
    std::string next;
    bool back = false;
    int within = 0; // 0 if not specified
    bool findPointers = false;
    std::string checkPointers;
    int depth = 0;
    int maxOffset = 0;
    int limit = 100;
    int align = 0; // 0 for the default
    std::string expect;
    std::string patch;
    std::string hook;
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
        TCLAP::ValueArg<std::string> sectionArg("", "section", "Section name to search for pattern (default '.text'); 'loaded' for the whole file, including headers", false, ".text", "string", cmd);
        TCLAP::ValueArg<std::string> addressArg("", "address", "Address relative to the start of the section, decimal or 0x hex (skip pattern search)", false, "", "int", cmd);
        TCLAP::ValueArg<std::string> patternArg("", "pattern", "Pattern to search for in section", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> symbolArg("", "symbol", "Function or variable to use as the location, optionally with an offset, e.g. 'main+0x10' (ELF only)", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> absoluteArg("", "absolute", "Absolute address in the memory of the process, decimal or 0x hex", false, "", "int", cmd);
        TCLAP::ValueArg<std::string> followArg("", "follow", "Follow pointers from the location: read a pointer, add the first offset, and repeat for the others, e.g. '0x10,0x48'", false, "", "offsets", cmd);
        TCLAP::ValueArg<int> matchArg("", "match", "Which match to use if there is more than one for the pattern or symbol, starting at 1 (required to patch)", false, 0, "int", cmd);
        TCLAP::ValueArg<std::string> offsetArg("", "offset", "Offset from pattern or symbol to patch, decimal or 0x hex (default 0)", false, "0", "int", cmd);

        // Actions
        TCLAP::ValueArg<int> readArg("", "read", "Read and display a number of bytes at offset", false, -1, "int", cmd);
        TCLAP::ValueArg<std::string> readAsArg("", "read-as", "Read and display values of a type: " + value::typeNames(), false, "", "type", cmd);
        TCLAP::ValueArg<int> countArg("", "count", "Number of values for read-as (default 1), or the most characters for text (default 256)", false, 1, "int", cmd);
        TCLAP::ValueArg<std::string> scanArg("", "scan", "Search all writable memory for a hex pattern, type:value, or type:min..max; or only a type of number for all of them, with --results", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> resultsArg("", "results", "File to save the results of a scan in, to narrow them down with --next", false, "", "file", cmd);
        TCLAP::ValueArg<std::string> nextArg("", "next", "Only keep the results that are now: a value or min..max, changed, unchanged, increased, or decreased", false, "", "string", cmd);
        TCLAP::SwitchArg backArg("", "back", "Go back to the results before the last --next", cmd);
        TCLAP::ValueArg<std::string> withinArg("", "within", "Search for several values that are at most this many bytes apart, e.g. --scan int32:10,20,30 --within 64", false, "", "int", cmd);
        TCLAP::SwitchArg findPointersArg("", "find-pointers", "Find chains of pointers that lead to an absolute address, to find it again after a restart", cmd);
        TCLAP::ValueArg<std::string> checkPointersArg("", "check-pointers", "Follow the chains in a file from --find-pointers, and keep the ones that lead to the value of --expect, or to an absolute address", false, "", "file", cmd);
        TCLAP::ValueArg<int> depthArg("", "depth", "Most pointers in a chain for find-pointers (default 6)", false, 6, "int", cmd);
        TCLAP::ValueArg<std::string> maxOffsetArg("", "max-offset", "Largest offset to add to a pointer for find-pointers (default 0x1000)", false, "0x1000", "int", cmd);
        TCLAP::ValueArg<int> limitArg("", "limit", "Most results to show for scans and pointers (default 100)", false, 100, "int", cmd);
        TCLAP::ValueArg<int> alignArg("", "align", "Only scan addresses that are a multiple of this (default is the size of numbers, or 1)", false, 0, "int", cmd);
        TCLAP::ValueArg<std::string> expectArg("", "expect", "Only patch if these bytes are there now (wildcards allowed)", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> patchArg("", "patch", "Patch to apply at offset, as hex or type:value (e.g. int32:1337)", false, "", "string", cmd);
        TCLAP::ValueArg<std::string> hookArg("", "hook", "Code to run at offset instead of the bytes in expect, as hex. It goes in new memory (64-bit only)", false, "", "string", cmd);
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
                &sectionArg, &addressArg, &absoluteArg, &patternArg, &symbolArg, &followArg, &readAsArg, &countArg,
                &scanArg, &limitArg, &alignArg, &matchArg, &offsetArg, &readArg, &expectArg, &patchArg, &hookArg, &applyArg, &noUndoArg,
                &resultsArg, &nextArg, &backArg, &withinArg,
                &findPointersArg, &checkPointersArg, &depthArg, &maxOffsetArg
            }) {
                require(!arg->isSet(), std::format("Undo can't be used with {}", arg->getName()));
            }
            opts.verbose = opts.verbose || opts.interactive || opts.dryRun;
            return opts;
        }

        opts.limit = limitArg.getValue();
        require(opts.limit > 0 && opts.limit <= 1000000, "Limit must be at least 1, and at most 1000000");
        try {
            if (withinArg.isSet()) {
                const long long within = parseNumber(withinArg.getValue());
                if (within < 1 || within > (1 << 20)) throw std::out_of_range("range");
                opts.within = within;
            }
        } catch (const std::logic_error&) {
            require(false, "Within must be a number from 1 to 1048576 (decimal or 0x hex)");
        }

        // The process is in the results file
        opts.results = resultsArg.getValue();
        opts.next = nextArg.getValue();
        opts.back = backArg.getValue();
        require(!resultsArg.isSet() || !opts.results.empty(), "Results needs a file");
        if (nextArg.isSet() || backArg.isSet()) {
            require(nextArg.isSet() != backArg.isSet(), "Only one of next and back can be used");
            require(resultsArg.isSet(), "Next and back need the results file of a scan");
            require(!nextArg.isSet() || !opts.next.empty(), "Next needs a condition");
            require(!backArg.isSet() || !withinArg.isSet(), "Back can't be used with within");
            for (TCLAP::Arg* arg : std::initializer_list<TCLAP::Arg*>{
                &pidArg, &cmdlineArg, &statusNameArg, &mapArg, &showMapsArg, &showSectionsArg, &showSymbolsArg,
                &sectionArg, &addressArg, &absoluteArg, &patternArg, &symbolArg, &followArg, &readAsArg, &countArg,
                &scanArg, &alignArg, &matchArg, &offsetArg, &readArg, &expectArg, &patchArg, &hookArg, &applyArg,
                &findPointersArg, &checkPointersArg, &depthArg, &maxOffsetArg
            }) {
                require(!arg->isSet(), std::format("Next and back can't be used with {}", arg->getName()));
            }
            opts.verbose = true;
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
                &showMapsArg, &showSectionsArg, &showSymbolsArg, &sectionArg, &addressArg, &absoluteArg, &patternArg,
                &symbolArg, &followArg, &readAsArg, &countArg, &scanArg, &limitArg, &alignArg,
                &matchArg, &offsetArg, &readArg, &expectArg, &patchArg, &hookArg, &resultsArg, &nextArg, &backArg, &withinArg,
                &findPointersArg, &checkPointersArg, &depthArg, &maxOffsetArg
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

        const int locations = patternArg.isSet() + addressArg.isSet() + symbolArg.isSet() + absoluteArg.isSet();
        const int lists = showMapsArg.isSet() + showSectionsArg.isSet() + showSymbolsArg.isSet() + scanArg.isSet();
        require(lists <= 1, "Only one list or scan can be used");
        require(lists == 0 || locations == 0, "Lists and scan can't be combined with a location");

        // Locate and Action opts
        opts.section = string::toLower(sectionArg.getValue());
        opts.pattern = string::trim(parseBytes("Pattern", patternArg.getValue()));
        opts.symbol = symbolArg.getValue();
        opts.match = matchArg.getValue();
        // A range is only possible when nothing is written
        opts.expect = checkPointersArg.isSet() ? expectArg.getValue() : parseBytes("Expect", expectArg.getValue());
        opts.patch = parseBytes("Patch", patchArg.getValue());
        opts.hook = parseBytes("Hook", hookArg.getValue());
        opts.read = readArg.getValue();

        try {
            if (addressArg.isSet()) opts.address = parseNumber(addressArg.getValue());
            if (addressArg.isSet() && opts.address < 0) throw std::out_of_range("negative");
        } catch (const std::logic_error&) {
            require(false, "Address must be a positive number (decimal or 0x hex)");
        }

        try {
            if (absoluteArg.isSet()) {
                const long long absolute = parseNumber(absoluteArg.getValue());
                if (absolute <= 0) throw std::out_of_range("not positive");
                opts.absolute = absolute;
            }
        } catch (const std::logic_error&) {
            require(false, "Absolute address must be a positive number (decimal or 0x hex)");
        }

        try {
            if (followArg.isSet()) opts.follow = value::parseOffsets(followArg.getValue());
        } catch (const std::invalid_argument& e) {
            require(false, std::format("Follow: {}", e.what()));
        }
        require(!followArg.isSet() || locations == 1, "Follow needs a pattern, symbol, address or absolute address");

        if (readAsArg.isSet()) {
            opts.readAs = value::parseType(readAsArg.getValue());
            require(opts.readAs.has_value(), std::format("'{}' is not a type, use one of: {}", readAsArg.getValue(), value::typeNames()));
            require(!readArg.isSet(), "Only one of read and read-as can be used");
            opts.count = countArg.isSet() ? countArg.getValue() : value::isString(*opts.readAs) ? 256 : 1;
            require(opts.count > 0 && opts.count <= (1 << 24), "Count must be at least 1, and at most 16777216");
            opts.read = opts.count * static_cast<int>(value::sizeOf(*opts.readAs));
        }
        require(!countArg.isSet() || readAsArg.isSet(), "Count needs read-as");

        opts.findPointers = findPointersArg.getValue();
        opts.checkPointers = checkPointersArg.getValue();
        const bool isPointers = findPointersArg.isSet() || checkPointersArg.isSet();
        if (isPointers) {
            require(findPointersArg.isSet() != checkPointersArg.isSet(), "Only one of find-pointers and check-pointers can be used");
            for (TCLAP::Arg* arg : std::initializer_list<TCLAP::Arg*>{
                &mapArg, &showMapsArg, &showSectionsArg, &showSymbolsArg, &sectionArg, &addressArg, &patternArg, &symbolArg,
                &followArg, &readAsArg, &countArg, &scanArg, &alignArg, &matchArg, &offsetArg, &readArg, &patchArg, &hookArg, &withinArg
            }) {
                require(!arg->isSet(), std::format("Find-pointers and check-pointers can't be used with {}", arg->getName()));
            }
            require(!findPointersArg.isSet() || (absoluteArg.isSet() && !expectArg.isSet()), "Find-pointers needs an absolute address");
            require(!checkPointersArg.isSet() || !opts.checkPointers.empty(), "Check-pointers needs a file");
            require(!checkPointersArg.isSet() || absoluteArg.isSet() || !opts.expect.empty(), "Check-pointers needs a value to expect, or an absolute address");
        }
        require(findPointersArg.isSet() || (!depthArg.isSet() && !maxOffsetArg.isSet()), "Depth and max-offset need find-pointers");
        opts.depth = depthArg.getValue();
        require(opts.depth >= 1 && opts.depth <= 10, "Depth must be a number from 1 to 10");
        try {
            const long long maxOffset = parseNumber(maxOffsetArg.getValue());
            if (maxOffset < 0 || maxOffset > (1 << 20)) throw std::out_of_range("range");
            opts.maxOffset = maxOffset;
        } catch (const std::logic_error&) {
            require(false, "Max-offset must be a number from 0 to 1048576 (decimal or 0x hex)");
        }

        opts.scan = scanArg.getValue();
        opts.align = alignArg.getValue();
        require(!scanArg.isSet() || !opts.scan.empty(), "Scan needs something to search for");
        require(scanArg.isSet() || isPointers || (!limitArg.isSet() && !resultsArg.isSet()), "Limit and results need a scan, or pointers to find or check");
        require(scanArg.isSet() || (!alignArg.isSet() && !withinArg.isSet()), "Align and within need scan");
        require(!scanArg.isSet() || (!mapArg.isSet() && !sectionArg.isSet()), "Scan always searches everything, map and section can't be used");
        require(!alignArg.isSet() || (opts.align > 0 && opts.align <= 4096 && (opts.align & (opts.align - 1)) == 0), "Align must be a power of 2, up to 4096");

        try {
            long long offset = parseNumber(offsetArg.getValue());
            if (offset != static_cast<int>(offset)) throw std::out_of_range("too large");
            opts.offset = offset;
        } catch (const std::logic_error&) {
            require(false, "Offset must be a number (decimal or 0x hex)");
        }

        require((!readArg.isSet() && !readAsArg.isSet()) || opts.read > 0, "Read must be at least 1 byte");
        require(locations <= 1, "Only one of pattern, symbol, address and absolute can be used");
        require(!absoluteArg.isSet() || (!sectionArg.isSet() && !offsetArg.isSet()), "Section and offset can't be used with absolute");
        require(!symbolArg.isSet() || !opts.symbol.empty(), "Symbol can't be empty");
        require(!symbolArg.isSet() || !sectionArg.isSet(), "Section can't be used with symbol");
        require((opts.read >= 0) + patchArg.isSet() + hookArg.isSet() <= 1, "Only one of read, patch and hook can be used");
        require(locations == 1 || (opts.read < 0 && !patchArg.isSet() && !hookArg.isSet()), "Read, patch and hook need a pattern, symbol or address");
        require(!patternArg.isSet() || !opts.section.empty(), "Section must be specified when using pattern");
        require(!patternArg.isSet() || hex::isValid(opts.pattern), "Pattern must be a valid hex string (wildcards allowed)");
        require(!opts.pattern.starts_with('?'), "Pattern can't start with a wildcard");
        require(!patchArg.isSet() || hex::isValid(opts.patch, true), "Patch must be a valid hex string");
        require(!hookArg.isSet() || hex::isValid(opts.hook, true), "Hook must be a valid hex string");
        require(!hookArg.isSet() || hex::split(opts.expect).size() >= hook::JUMP_SIZE, "Hook needs at least 5 bytes to expect, all of them are replaced");
        require(!expectArg.isSet() || isPointers || hex::isValid(opts.expect), "Expect must be a valid hex string (wildcards allowed)");
        require(!expectArg.isSet() || isPointers || patchArg.isSet() || hookArg.isSet(), "Expect can only be used with patch, hook and check-pointers");
        require(!matchArg.isSet() || ((patternArg.isSet() || symbolArg.isSet()) && opts.match >= 1), "Match must be at least 1, and needs a pattern or symbol");

        // Some options require verbose to make any sense
        if (opts.interactive || opts.dryRun || opts.read >= 0 || (opts.patch.empty() && opts.hook.empty())) {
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

/** Describe an address relative to the file it is in, because that is the same every time a program runs */
class Modules {
    std::vector<pointers::Module> m_modules;
public:
    /** Has to be created while attached */
    explicit Modules(pid_t pid)
    {
        // Broken or 32-bit files are not interesting here
        const log::LogLevel level = log::getLogLevel();
        log::setLogLevel(log::LogLevel::Quiet);
        const std::string program = proc::findMainMap(pid).name;
        const std::string folder = program.substr(0, program.rfind('/') + 1);
        for (auto& map : proc::getMaps(pid)) {
            if (!map.isFile() || map.offset != 0 || map.name.starts_with("/dev/")) continue;
            try {
                Region region;
                if (pe::isValidPE(map)) region = pe::PeMap(map).getImage();
                else if (elf::isValidElf(map)) region = elf::ElfMap(map).getLoadedRegion();
                region.name = map.name.substr(map.name.rfind('/') + 1);
                // Something else can open a file that is already loaded. The first one is what --map finds too
                const bool isNew = std::ranges::none_of(m_modules, [&](auto& module) { return module.region.name == region.name; });
                if (region.isValid() && isNew) m_modules.push_back({region, !folder.empty() && map.name.starts_with(folder)});
            } catch (const std::exception&) {}
        }
        log::setLogLevel(level);
    }

    const Region* find(uint64_t address) const
    {
        for (auto& module : m_modules) if (module.region.contains(address)) return &module.region;
        return nullptr;
    }

    const std::vector<pointers::Module>& all() const { return m_modules; }
};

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
        const pe::PeMap peMap = openPe(map);
        section = opts.section == "loaded" ? peMap.getImage() : pe::PeMap(peMap).getSection(opts.section);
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
Patch locateSymbol(const options& opts, const Target& target, bool unique, bool& isElf, json::Object& result)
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
    if (opts.match == 0 && found.size() > 1 && unique)
        throw CliError(ExitCode::Ambiguous, std::format("There are {} symbols named '{}', not patching. Use --match to choose one", found.size(), name));

    const elf::Symbol& symbol = found[opts.match > 0 ? opts.match - 1 : 0];
    const Region section = file.getSectionAt(symbol.address);
    const long long address = static_cast<long long>(symbol.address - section.start) + offset;
    if (address < 0 || static_cast<size_t>(address) >= section.size())
        throw CliError(ExitCode::Memory, std::format("'{}' is outside of section {}", opts.symbol, section.name));

    logInfo(std::format("Symbol {} at {:#x} in {}", symbol.demangled, symbol.address, section.name));
    return Patch(section, static_cast<uintptr_t>(address), opts.patch);
}

/** Report where the pattern was found, and choose which match to use. If unique, there must not be a choice */
void selectMatch(const options& opts, Patch& patch, bool unique, json::Object& result)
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
    } else if (matches.size() > 1 && unique) {
        throw CliError(ExitCode::Ambiguous, std::format(
            "The pattern was found {} times, not patching. Use a longer pattern, or --match to choose one", matches.size()));
    }
}

void runRead(const options& opts, const Patch& patch, json::Object& result)
{
    // Use the patch address, so that offset applies to a pattern
    const uintptr_t address = patch.patchAddress();
    // Text usually ends long before the most characters that were asked for, so those don't have to exist
    const bool isText = opts.readAs && value::isString(*opts.readAs);
    const size_t size = isText && address < patch.region().size()
        ? std::min<size_t>(opts.read, patch.region().size() - address)
        : opts.read;
    const std::vector<uint8_t> data = readBytes(patch.region(), address, size);

    result.add("size", int64_t(data.size())).add("bytes", hex::toHex(data.data(), data.size()));
    if (opts.readAs) {
        const size_t valueSize = value::sizeOf(*opts.readAs);
        const uint64_t start = patch.region().start + address;
        json::Array values;
        if (isText) {
            const std::string text = value::toText(*opts.readAs, data);
            values.add(text);
            logInfo(std::format("{:#x}: {}", start, text));
        }
        for (size_t i = 0; !isText && i + valueSize <= data.size(); i += valueSize) {
            const std::string text = value::toText(*opts.readAs, {data.begin() + i, data.begin() + i + valueSize});
            values.addNumber(text);
            logInfo(std::format("{:#x}: {}", start + i, text));
        }
        result.add("values", values);
        if (isText) return;
    } else {
        logInfo(std::format(
            "Read {} bytes in region {}\n{}",
            data.size(), patch.region().toString(), hex::dump(data.data(), data.size(), address)
        ));
    }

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

/** Get the bytes to write for a hook before it is located: anything that has the same size */
std::string hookPlaceholder(const options& opts)
{
    std::string bytes;
    for (size_t i = 0; i < hex::split(opts.expect).size(); i++) bytes += "00 ";
    return string::trim(bytes);
}

/** Replace the placeholder by a jump to a new hook. Nothing changes in the process until the patches are applied */
Patch makeHook(const options& opts, const Target& target, const Patch& patch, std::vector<hook::Hook>& hooks, json::Object& result)
{
    // The size of the pointers says enough about a Windows program, Elf files are always 64-bit here
    proc::Map map = findMap(opts, target);
    if (pe::isValidPE(map) && openPe(map).pointerSize() != sizeof(uint64_t))
        throw CliError(ExitCode::Error, "Hooks are only possible in 64-bit programs");

    const Region region = patch.region();
    const hook::Hook hook = hook::plan(target.pid, region.start + patch.patchAddress(), patch.patch().size(), hex::parse(opts.hook), hooks);
    hooks.push_back(hook);
    result.add("hook", json::Object().add("address", toHexAddress(hook.address)).add("size", int64_t(hook.code.size())));
    logInfo(std::format("Hook: {} bytes of code go to {:#x}", hook.code.size(), hook.address));
    return Patch(region, patch.patchAddress(), hook.jump);
}

/** Apply every patch, or none of them if one fails. The patches of hooks are the jumps to them */
void applyPatches(const options& opts, std::vector<Patch>& patches, const std::vector<hook::Hook>& hooks, bool isElf, const std::string& statusName, json::Object& result)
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

    // Failed writes are logged
    auto attempt = [](auto action) {
        try { return action(); } catch (const std::runtime_error&) { return false; }
    };

    // The code has to be there before anything can jump to it
    const pid_t pid = patches.front().region().pid;
    size_t installed = 0;
    auto uninstallHooks = [&] {
        bool ok = true;
        while (installed > 0) ok = attempt([&] { hook::uninstall(pid, hooks[--installed]); return true; }) && ok;
        return ok;
    };

    std::string undoFile;
    try {
        for (auto& hook : hooks) hook::clearSite(pid, hook);
        for (auto& hook : hooks) {
            hook::install(pid, hook);
            installed++;
        }
        // Save first, so that there is no moment where a patch is applied and can't be undone
        if (!opts.noUndo) undoFile = saveUndoFile(patches, statusName);
    } catch (...) {
        uninstallHooks();
        throw;
    }

    for (size_t i = 0; i < patches.size(); i++) {
        if (attempt([&] { return patches[i].apply(); })) {
            logInfo(std::format("Patch applied\n{}", patches[i].dumpPatch()));
            continue;
        }

        bool restored = true;
        for (size_t j = i; j-- > 0;) restored = attempt([&] { return patches[j].restore(); }) && restored;

        if (!restored) throw CliError(ExitCode::Memory, "Failed to apply patch, and FAILED TO RESTORE the ones before it. The process may be unstable");
        uninstallHooks();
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

/** Create a patch for an absolute address, in whichever map contains it */
Patch patchAt(uint64_t address, const Target& target, const std::string& bytes)
{
    for (const proc::Map& map : proc::getMaps(target.pid)) {
        if (!map.contains(address)) continue;
        Region region = map;
        if (region.name.empty()) region.name = "[anonymous]";
        return Patch(region, static_cast<uintptr_t>(address - map.start), bytes);
    }
    throw CliError(ExitCode::Memory, std::format("{:#x} is not in the memory of the process", address));
}

/** Follow a chain of pointers, the same way as Cheat Engine: read a pointer and add the offset, for each offset */
uint64_t followPointers(const options& opts, uint64_t address, const Target& target, json::Object& result)
{
    proc::Map map = findMap(opts, target);
    const size_t pointerSize = pe::isValidPE(map) ? openPe(map).pointerSize() : sizeof(uint64_t);

    json::Array chain;
    for (size_t i = 0; i < opts.follow.size(); i++) {
        chain.add(toHexAddress(address));
        uint64_t pointer = 0;
        const bool ok = Region(target.pid, address, address + pointerSize).tryRead(0, &pointer, pointerSize) == static_cast<ssize_t>(pointerSize);
        if (!ok || pointer == 0) {
            result.add("pointers", chain);
            throw CliError(ExitCode::Memory, std::format("Can't follow pointer {} at {:#x}, it {}", i + 1, address, ok ? "is null" : "is not readable"));
        }
        logInfo(std::format("Pointer {:#x} -> {:#x} {:+#x}", address, pointer, opts.follow[i]));
        address = pointer + opts.follow[i];
    }
    result.add("pointers", chain);
    return address;
}

/** Find the section and location that the options describe, before following pointers */
Patch locateStart(const options& opts, const Target& target, bool unique, bool& isElf, json::Object& result)
{
    Patch patch;
    if (opts.absolute) {
        proc::Map map = proc::findMainMap(target.pid, target.processName);
        isElf = !pe::isValidPE(map);
        patch = patchAt(*opts.absolute, target, opts.patch);
    } else if (!opts.symbol.empty()) {
        patch = locateSymbol(opts, target, unique, isElf, result);
    } else {
        const Region section = findSection(opts, target, isElf);
        if (opts.address >= 0) {
            // Don't create the patch if the address is wrong, it would be reported as a failed read
            if (static_cast<size_t>(opts.address) >= section.size())
                throw CliError(ExitCode::Memory, std::format("Address {:#x} is past the end of region {}", opts.address, section.toString()));
            patch = Patch(section, opts.address, opts.patch);
        } else {
            patch = Patch(section, opts.pattern, opts.offset, opts.patch);
            selectMatch(opts, patch, unique, result);
        }
    }
    return patch;
}

/** Find the section and location that the options describe */
Patch locate(const options& opts, const Target& target, bool& isElf, json::Object& result)
{
    const bool unique = !opts.patch.empty();
    Patch patch;
    if (opts.follow.empty()) {
        patch = locateStart(opts, target, unique, isElf, result);
    } else {
        // The patch is for the end of the chain, not for the pointer at the start
        options startOpts = opts;
        startOpts.patch.clear();
        const Patch start = locateStart(startOpts, target, unique, isElf, result);
        patch = patchAt(followPointers(opts, start.region().start + start.patchAddress(), target, result), target, opts.patch);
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
    std::vector<hook::Hook> hooks;
    std::vector<std::string> names;
    json::Array results;
    bool isElf = false;

    for (auto& entry : file.patches) {
        const std::string name = entry.name.empty() ? std::to_string(patches.size() + 1) : entry.name;
        json::Object entryResult;
        entryResult.add("name", name);

        options entryOpts = opts;
        if (!entry.section.empty()) entryOpts.section = string::toLower(entry.section);
        entryOpts.pattern = value::toHex(entry.pattern);
        if (!entry.follow.empty()) entryOpts.follow = value::parseOffsets(entry.follow);
        entryOpts.symbol = entry.symbol;
        entryOpts.address = entry.address ? static_cast<long long>(*entry.address) : -1;
        entryOpts.offset = entry.offset.value_or(0);
        entryOpts.match = entry.match.value_or(0);
        entryOpts.expect = value::toHex(entry.expect);
        entryOpts.hook = value::toHex(entry.hook);
        entryOpts.patch = entry.hook.empty() ? value::toHex(entry.patch) : hookPlaceholder(entryOpts);

        auto fail = [&](ExitCode code, const std::string& message) {
            results.add(entryResult);
            result.add("patches", results);
            throw CliError(code, std::format("Patch {}: {}", name, message));
        };

        try {
            logInfo(std::format("Patch {}", name));
            Patch patch = locate(entryOpts, target, isElf, entryResult);
            if (!entry.hook.empty() && patch.isValid()) patch = makeHook(entryOpts, target, patch, hooks, entryResult);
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
    applyPatches(opts, patches, hooks, isElf, target.statusName, result);
}

/** A comma separated list, like "int32:1,2,3" or "int32:1,float:0.5". The type can be left out if it is the same as before */
std::vector<scan::Query> parseGroup(const std::string& text, const std::string& firstType)
{
    std::vector<scan::Query> queries;
    std::string type = firstType;
    for (size_t start = 0; start <= text.size();) {
        const size_t comma = std::min(text.find(',', start), text.size());
        std::string item = string::trim(text.substr(start, comma - start));
        const size_t colon = item.find(':');
        if (colon != std::string::npos) type = item.substr(0, colon);
        else if (!type.empty()) item = type + ":" + item;
        queries.push_back(scan::Query::parse(item));
        if (queries.back().any) throw std::invalid_argument("a group needs values");
        start = comma + 1;
    }
    if (queries.size() < 2) throw std::invalid_argument("a group needs at least 2 values, like int32:1,2");
    return queries;
}

/** Show the matches of a scan. Values are only known if the results were saved */
void showMatches(const options& opts, const std::vector<scan::ScanResults::Match>& found, std::optional<value::Type> type,
                 const std::vector<proc::Map>& maps, const Modules& modules, json::Object& result)
{
    json::Array matches;
    for (const auto& [address, bytes] : found) {
        std::string description;
        json::Object match;
        match.add("address", toHexAddress(address));
        if (const Region* module = modules.find(address)) {
            description = std::format("{}+{:#x}", module->name, address - module->start);
            match.add("module", module->name).add("offset", toHexAddress(address - module->start));
        } else {
            for (auto& map : maps) if (map.contains(address)) description = map.name;
            if (!description.empty()) match.add("map", description);
        }
        std::string text;
        if (!bytes.empty()) {
            text = type ? value::toText(*type, bytes) : hex::toHex(bytes.data(), bytes.size());
            match.add("value", text);
        }
        matches.add(match);
        if (!opts.json) std::cout << std::format("{:#x}{}{}", address, text.empty() ? "" : " = " + text, description.empty() ? "" : " " + description) << std::endl;
    }
    result.add("matches", matches);
}

void showResults(const options& opts, const scan::ScanResults& results, const scan::Scanner& scanner, const Modules& modules, json::Object& result)
{
    result.add("step", int64_t(results.steps())).add("matchCount", int64_t(results.count()));
    showMatches(opts, results.matches(opts.limit), results.type(), scanner.maps(), modules, result);
    logInfo(std::format("Step {}: {} match(es)", results.steps(), results.count()));
    if (results.count() > static_cast<uint64_t>(opts.limit)) logInfo(std::format("Showing the first {}, use --limit for more", opts.limit));
}

void runScan(const options& opts, const Target& target, json::Object& result)
{
    result.add("action", "scan");

    scan::Query query;
    std::vector<scan::Query> group;
    try {
        if (opts.within > 0) group = parseGroup(opts.scan, "");
        else query = scan::Query::parse(opts.scan);
    } catch (const std::invalid_argument& e) {
        throw CliError(ExitCode::Usage, std::format("Scan: {}", e.what()));
    }
    if (query.any && opts.results.empty()) throw CliError(ExitCode::Usage, "Scan: every value matches, use --results to compare them later");
    if (opts.align > 0) query.align = opts.align;
    for (auto& one : group) if (opts.align > 0) one.align = opts.align;
    if (!group.empty()) {
        query = group.front();
        for (auto& one : group) {
            if (!opts.results.empty() && (one.type != query.type || one.size() != query.size()))
                throw CliError(ExitCode::Usage, "Scan: the values of a group need the same type and length to save them");
        }
    }

    // Only attach to open everything, so that the process doesn't freeze during the scan
    attachToTarget(opts, target);
    const scan::Scanner scanner(target.pid);
    const Modules modules(target.pid);
    std::optional<scan::ScanResults> results;
    if (!opts.results.empty()) results.emplace(scan::ScanResults::create(opts.results, target.pid, query));
    proc::detach(target.pid);

    std::vector<uintptr_t> addresses;
    if (!group.empty()) addresses = scan::scanGroup(scanner, group, opts.within);

    if (results) {
        const uint64_t count = results->scan(scanner, query, group.empty() ? nullptr : &addresses);
        if (count == 0) {
            result.add("matchCount", int64_t(0));
            throw CliError(ExitCode::NotFound, "Not found in writable memory, nothing was saved");
        }
        result.add("results", opts.results);
        return showResults(opts, *results, scanner, modules, result);
    }

    scan::Result found;
    if (group.empty()) {
        found = scanner.scan(query, opts.limit);
        logInfo(std::format("Found {} time(s) in {} MB of writable memory", found.count, found.scanned / 1000000));
        result.add("scannedBytes", int64_t(found.scanned));
    } else {
        found.count = addresses.size();
        addresses.resize(std::min<size_t>(addresses.size(), opts.limit));
        found.addresses = addresses;
        logInfo(std::format("Found {} value(s) that are part of a group", found.count));
    }
    std::vector<scan::ScanResults::Match> matches;
    for (const uintptr_t address : found.addresses) matches.push_back({address, {}});
    result.add("matchCount", int64_t(found.count));
    showMatches(opts, matches, query.type, scanner.maps(), modules, result);
    if (found.count > found.addresses.size()) logInfo(std::format("Showing the first {}, use --limit for more", found.addresses.size()));
    if (found.count == 0) throw CliError(ExitCode::NotFound, "Not found in writable memory");
}

/** Narrow down the results of a scan, or go back */
void runNext(const options& opts, json::Object& result)
{
    result.add("action", opts.back ? "back" : "next");

    scan::ScanResults results = scan::ScanResults::open(opts.results);
    const pid_t pid = results.pid();
    auto checkProcess = [&] {
        if (!results.isProcessRunning()) throw CliError(ExitCode::ProcessNotFound, std::format("The scanned process ({}) is gone, start again with --scan", pid));
    };

    scan::Condition condition;
    std::vector<scan::Query> group;
    try {
        if (opts.within > 0) group = parseGroup(opts.next, results.type() ? std::string(value::typeName(*results.type())) : "");
        else if (!opts.back) condition = results.parseCondition(opts.next);
        for (auto& query : group) {
            if (query.type != results.type() || query.size() != results.size()) throw std::invalid_argument("must have the same type and length as the first scan");
            query.align = results.align();
        }
    } catch (const std::invalid_argument& e) {
        throw CliError(ExitCode::Usage, std::format("Next: {}", e.what()));
    }

    checkProcess();
    attach(pid);
    checkProcess(); // it could have been replaced between checking and attaching
    const scan::Scanner scanner(pid);
    const Modules modules(pid);
    proc::detach(pid);

    result.add("results", opts.results);
    if (opts.back) {
        if (results.steps() < 2) throw CliError(ExitCode::Error, "This is the first scan, there is nothing to go back to");
        results.back();
    } else {
        if (!group.empty()) {
            condition.kind = scan::Condition::Kind::Addresses;
            condition.addresses = scan::scanGroup(scanner, group, opts.within);
        }
        if (results.next(scanner, condition) == 0) {
            result.add("step", int64_t(results.steps())).add("matchCount", int64_t(0));
            throw CliError(ExitCode::NotFound, std::format("Nothing is left, so this step was not saved. There are still {} match(es) from step {}", results.count(), results.steps()));
        }
    }
    showResults(opts, results, scanner, modules, result);
}

/** Show chains of pointers and save them, if there is a file for it */
void showPointers(const options& opts, const Target& target, const std::vector<pointers::Followed>& found, size_t pointerSize, json::Object& result)
{
    json::Array chains;
    for (size_t i = 0; i < found.size() && i < static_cast<size_t>(opts.limit); i++) {
        const auto& [chain, address] = found[i];
        json::Array offsets;
        for (const int64_t offset : chain.follow) offsets.addNumber(std::to_string(offset));
        chains.add(json::Object()
            .add("module", chain.module)
            .add("offset", toHexAddress(chain.offset))
            .add("follow", offsets)
            .add("address", toHexAddress(address)));
        if (!opts.json) std::cout << std::format("{:#x} {}", address, chain.toString()) << std::endl;
    }
    result.add("chainCount", int64_t(found.size())).add("chains", chains);
    if (found.size() > static_cast<size_t>(opts.limit)) logInfo(std::format("Showing the first {}, use --limit for more", opts.limit));

    if (!opts.results.empty()) {
        pointers::File file{pointerSize, {}};
        for (auto& one : found) file.chains.push_back(one.chain);
        file.save(opts.results);
        result.add("results", opts.results);
    }

    const pointers::Chain& first = found.front().chain;
    const std::string text = first.toString();
    logInfo(std::format("\nTo use the first one: fatigue -s '{}' --map '{}' --section loaded --address {:#x} --follow {}",
        target.statusName, first.module, first.offset, text.substr(text.rfind(' ') + 1)));
}

void runPointers(const options& opts, const Target& target, json::Object& result)
{
    result.add("action", opts.findPointers ? "find-pointers" : "check-pointers");

    pointers::File file;
    std::optional<scan::Query> expected;
    if (!opts.findPointers) {
        file = pointers::File::load(opts.checkPointers);
        try {
            if (!opts.expect.empty()) expected = scan::Query::parse(opts.expect);
            if (expected && expected->any) throw std::invalid_argument("needs a value");
        } catch (const std::invalid_argument& e) {
            throw CliError(ExitCode::Usage, std::format("Expect: {}", e.what()));
        }
    }
    // Finding pointers can take a while, so don't wait until the end to say this
    if (!opts.results.empty() && std::filesystem::exists(opts.results))
        throw CliError(ExitCode::Error, std::format("{} already exists", opts.results));

    attachToTarget(opts, target);
    const scan::Scanner scanner(target.pid);
    const Modules modules(target.pid);
    proc::Map map = proc::findMainMap(target.pid, target.processName);
    const size_t pointerSize = map.isValid() && pe::isValidPE(map) ? openPe(map).pointerSize() : sizeof(uint64_t);
    proc::detach(target.pid);

    if (opts.findPointers) {
        if (const Region* module = modules.find(*opts.absolute)) {
            throw CliError(ExitCode::Error, std::format("{:#x} doesn't need pointers, it is always at {}+{:#x} (--map '{}' --section loaded --address {:#x})",
                *opts.absolute, module->name, *opts.absolute - module->start, module->name, *opts.absolute - module->start));
        }
        if (std::ranges::none_of(scanner.maps(), [&](auto& one) { return one.contains(*opts.absolute); }))
            throw CliError(ExitCode::Memory, std::format("{:#x} is not in writable memory of the process", *opts.absolute));

        pointers::Options options;
        options.depth = opts.depth;
        options.maxOffset = opts.maxOffset;
        options.pointerSize = pointerSize;
        pointers::Found found = pointers::find(scanner, modules.all(), *opts.absolute, options);
        result.add("pointerCount", int64_t(found.pointerCount)).add("limited", found.isLimited);
        const size_t count = found.chains.size();
        // The process is running, so some can be gone already
        const auto working = pointers::check(scanner, modules.all(), found.chains, pointerSize, [&](uintptr_t address) { return address == *opts.absolute; });
        if (working.empty()) {
            result.add("chainCount", int64_t(0));
            throw CliError(ExitCode::NotFound, "No chains found, try a higher --depth or --max-offset");
        }
        showPointers(opts, target, working, pointerSize, result);
        logInfo(std::format("Found {} chain(s) in {} pointers", working.size(), found.pointerCount));
        if (count > working.size()) logInfo(std::format("Left out {} that changed during the search", count - working.size()));
        if (found.isLimited) logInfo("There are more, but those are less likely to be right");
        return;
    }

    if (file.pointerSize != pointerSize) throw CliError(ExitCode::Error, "The chains are from a program with a different pointer size");
    const auto kept = pointers::check(scanner, modules.all(), file.chains, pointerSize, [&](uintptr_t address) {
        if (opts.absolute && address != *opts.absolute) return false;
        if (!expected) return true;
        std::vector<uint8_t> data(expected->size());
        if (scanner.readAt(address, data.data(), data.size()) != data.size()) return false;
        return expected->matches(data);
    });
    result.add("checkedCount", int64_t(file.chains.size()));
    if (kept.empty()) {
        result.add("chainCount", int64_t(0));
        throw CliError(ExitCode::NotFound, std::format("None of the {} chain(s) lead there", file.chains.size()));
    }
    showPointers(opts, target, kept, pointerSize, result);
    logInfo(std::format("Kept {} of {} chain(s)", kept.size(), file.chains.size()));
}

void run(const options& opts, json::Object& result)
{
    if (opts.ptrace) logInfo("Using PTRACE for memory access");
    mem::setAccessMethod(opts.ptrace ? mem::AccessMethod::PTRACE : mem::AccessMethod::IO);

    if (!opts.undo.empty()) return runUndo(opts, result);
    if (!opts.apply.empty()) return runApply(opts, result);
    if (!opts.next.empty() || opts.back) return runNext(opts, result);

    const Target target = findProcess(opts, result);

    if (!opts.showMaps.empty()) return showMaps(opts, target.pid, result);
    if (!opts.scan.empty()) return runScan(opts, target, result);
    if (opts.findPointers || !opts.checkPointers.empty()) return runPointers(opts, target, result);
    if (opts.showSections || !opts.showSymbols.empty()) {
        attachToTarget(opts, target);
        return opts.showSections ? showSections(opts, target, result) : showSymbols(opts, target, result);
    }

    // If no location, then we're done
    if (opts.address < 0 && opts.pattern.empty() && opts.symbol.empty() && !opts.absolute) {
        result.add("action", "find-process");
        logInfo("No location specified, exiting");
        return;
    }

    result.add("action", opts.read > 0 ? "read" : !opts.hook.empty() ? "hook" : !opts.patch.empty() ? "patch" : "search");

    attachToTarget(opts, target);
    if (opts.interactive) confirm(opts);
    if (opts.address >= 0 && opts.offset != 0) logWarning("Ignoring offset for specified address");

    bool isElf = false;
    options locateOpts = opts;
    if (!opts.hook.empty()) locateOpts.patch = hookPlaceholder(opts);
    Patch patch = locate(locateOpts, target, isElf, result);

    if (opts.read > 0) {
        runRead(opts, patch, result);
    } else if (!opts.patch.empty() || !opts.hook.empty()) {
        std::vector<hook::Hook> hooks;
        if (!opts.hook.empty() && patch.isValid()) patch = makeHook(opts, target, patch, hooks, result);
        checkPatch(opts, patch, result);
        std::vector<Patch> patches{patch};
        applyPatches(opts, patches, hooks, isElf, target.statusName, result);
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
    } catch (const scan::FileError &e) {
        code = ExitCode::Error;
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
