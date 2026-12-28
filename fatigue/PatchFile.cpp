#include <charconv>
#include <format>
#include <fstream>
#include <iterator>
#include <set>
#include <stdexcept>
#include "hook.hpp"
#include "PatchFile.hpp"
#include "utils.hpp"
#include "value.hpp"

namespace fatigue {
    static std::string_view trimSpaces(std::string_view str)
    {
        const char* spaces = " \t\r";
        const size_t start = str.find_first_not_of(spaces);
        if (start == std::string_view::npos) return {};
        return str.substr(start, str.find_last_not_of(spaces) - start + 1);
    }

    /** Parse a whole decimal or 0x hex number */
    template <typename T>
    static T parseNumber(std::string_view str)
    {
        std::string digits(str);
        const size_t sign = digits.starts_with('-') ? 1 : 0;
        int base = 10;
        if (digits.substr(sign).starts_with("0x")) {
            base = 16;
            digits.erase(sign, 2);
        }
        T number{};
        auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), number, base);
        // After removing 0x, there can't be another sign
        if (error != std::errc{} || end != digits.data() + digits.size() || digits.find('-', sign) != std::string::npos)
            throw std::invalid_argument(std::format("'{}' is not a valid number", str));
        return number;
    }

    PatchFile PatchFile::parse(std::string_view text)
    {
        PatchFile file;
        std::string section;
        std::set<std::string> seen; // keys in the current section
        bool hasFormat = false, hasProcess = false;
        int lineNumber = 0;

        while (!text.empty()) {
            const size_t end = text.find('\n');
            const std::string_view line = trimSpaces(text.substr(0, end));
            text = end == std::string_view::npos ? std::string_view{} : text.substr(end + 1);
            lineNumber++;

            if (line.empty() || line.starts_with('#')) continue;

            try {
                if (line.starts_with('[')) {
                    if (!hasFormat) throw std::invalid_argument("the first setting must be 'format'");
                    if (!line.ends_with(']')) throw std::invalid_argument("missing ]");
                    const std::string_view title = trimSpaces(line.substr(1, line.size() - 2));
                    seen.clear();
                    if (title == "process") {
                        if (hasProcess) throw std::invalid_argument("there can only be one [process]");
                        hasProcess = true;
                        section = "process";
                    } else if (title == "patch" || title.starts_with("patch ")) {
                        section = "patch";
                        file.patches.emplace_back();
                        file.patches.back().name = trimSpaces(title.substr(5));
                    } else {
                        throw std::invalid_argument(std::format("unknown section [{}]", title));
                    }
                    continue;
                }

                const size_t equals = line.find('=');
                if (equals == std::string_view::npos) throw std::invalid_argument("expected 'key = value'");
                const std::string key(trimSpaces(line.substr(0, equals)));
                const std::string value(trimSpaces(line.substr(equals + 1)));
                if (value.empty()) throw std::invalid_argument(std::format("'{}' has no value", key));
                if (!seen.insert(key).second) throw std::invalid_argument(std::format("'{}' is repeated", key));

                bool known = true;
                if (section.empty()) {
                    if (key == "format") {
                        if (parseNumber<int>(value) != VERSION) throw std::invalid_argument(std::format("format {} is not supported", value));
                        hasFormat = true;
                    } else if (!hasFormat) throw std::invalid_argument("the first setting must be 'format'");
                    else if (key == "name") file.name = value;
                    else if (key == "description") file.description = value;
                    else if (key == "source") file.source = value;
                    else known = false;
                } else if (section == "process") {
                    Process& process = file.process;
                    if (key == "status") process.status = value;
                    else if (key == "cmdline") process.cmdline = value;
                    else if (key == "map") process.map = value;
                    else if (key == "pid") process.pid = parseNumber<int64_t>(value);
                    else if (key == "start-time") process.startTime = parseNumber<uint64_t>(value);
                    else if (key == "boot-id") process.bootId = value;
                    else known = false;
                } else {
                    Entry& entry = file.patches.back();
                    if (key == "section") entry.section = value;
                    else if (key == "pattern") entry.pattern = value;
                    else if (key == "symbol") entry.symbol = value;
                    else if (key == "match") entry.match = parseNumber<int64_t>(value);
                    else if (key == "offset") entry.offset = parseNumber<int64_t>(value);
                    else if (key == "address") entry.address = parseNumber<uint64_t>(value);
                    else if (key == "follow") entry.follow = value;
                    else if (key == "absolute") entry.absolute = parseNumber<uint64_t>(value);
                    else if (key == "expect") entry.expect = value;
                    else if (key == "patch") entry.patch = value;
                    else if (key == "hook") entry.hook = value;
                    else known = false;
                }
                if (!known) throw std::invalid_argument(std::format("unknown setting '{}'", key));
            } catch (const std::invalid_argument& e) {
                throw std::invalid_argument(std::format("line {}: {}", lineNumber, e.what()));
            }
        }

        if (!hasFormat) throw std::invalid_argument("not a patch file: 'format' is missing");
        file.validate();
        return file;
    }

    PatchFile PatchFile::load(const std::string& path)
    {
        std::ifstream file(path, std::ios::binary);
        std::string text(std::istreambuf_iterator<char>(file), {});
        if (!file.is_open() || file.bad()) throw std::runtime_error(std::format("Could not read {}", path));
        return parse(text);
    }

    void PatchFile::validate() const
    {
        if (process.pid || process.startTime || !process.bootId.empty()) {
            if (!process.isExact()) throw std::invalid_argument("pid, start-time and boot-id must be used together");
            if (*process.pid <= 0 || *process.pid > INT32_MAX) throw std::invalid_argument("pid is out of range");
            if (!process.status.empty() || !process.cmdline.empty() || !process.map.empty())
                throw std::invalid_argument("pid can't be combined with status, cmdline or map");
        } else if (process.status.empty() == process.cmdline.empty()) {
            throw std::invalid_argument("[process] needs either status or cmdline");
        }

        if (patches.empty()) throw std::invalid_argument("there are no patches");

        for (size_t i = 0; i < patches.size(); i++) {
            const Entry& entry = patches[i];
            auto check = [&](bool ok, std::string_view message) {
                if (!ok) throw std::invalid_argument(std::format("patch {}: {}", entry.name.empty() ? std::to_string(i + 1) : entry.name, message));
            };

            const bool hasPattern = !entry.pattern.empty(), hasSymbol = !entry.symbol.empty();
            check(hasPattern + hasSymbol + entry.address.has_value() + entry.absolute.has_value() == 1, "needs exactly one of pattern, symbol, address or absolute");
            check(entry.absolute.has_value() == process.isExact(), "absolute must be used with pid, and only with pid");
            check(entry.section.empty() || (!entry.absolute && !hasSymbol), "section can't be used with symbol or absolute");
            // Values with a type are also allowed
            auto toHex = [&](const std::string& text) {
                try {
                    return value::toHex(text);
                } catch (const std::invalid_argument& e) {
                    check(false, e.what());
                    return std::string();
                }
            };
            check(!hasPattern || hex::isValid(toHex(entry.pattern)), "pattern is not valid hex");
            check(entry.follow.empty() || !entry.absolute, "follow can't be used with absolute");
            try {
                if (!entry.follow.empty()) value::parseOffsets(entry.follow);
            } catch (const std::invalid_argument& e) {
                check(false, e.what());
            }
            check(!entry.pattern.starts_with('?'), "pattern can't start with a wildcard");
            check(hasPattern || hasSymbol || (!entry.match && !entry.offset), "match and offset need a pattern or symbol");
            check(!entry.match || (*entry.match >= 1 && *entry.match <= INT32_MAX), "match starts at 1, or is out of range");
            check(!entry.address || *entry.address <= INT64_MAX, "address is out of range");
            check(!entry.offset || (*entry.offset >= INT32_MIN && *entry.offset <= INT32_MAX), "offset is out of range");
            check(entry.patch.empty() != entry.hook.empty(), "needs either patch or hook");
            check(entry.patch.empty() || hex::isValid(toHex(entry.patch), true), "patch is not valid hex");
            check(entry.hook.empty() || hex::isValid(toHex(entry.hook), true), "hook is not valid hex");
            check(entry.hook.empty() || !entry.absolute, "hook can't be used with absolute");
            check(entry.hook.empty() || hex::split(toHex(entry.expect)).size() >= hook::JUMP_SIZE, "hook needs at least 5 bytes to expect, all of them are replaced");
            check(entry.expect.empty() || hex::isValid(toHex(entry.expect)), "expect is not valid hex");
        }
    }

    std::string PatchFile::toString() const
    {
        validate();

        std::string out;
        auto add = [&](std::string_view key, std::string_view value) {
            if (value.empty()) return;
            if (value.find('\n') != std::string_view::npos || trimSpaces(value) != value)
                throw std::invalid_argument(std::format("'{}' can't contain line breaks or surrounding spaces", key));
            out += std::format("{} = {}\n", key, value);
        };
        auto addNumber = [&](std::string_view key, const auto& value, bool hex = false) {
            if (value) out += hex ? std::format("{} = {:#x}\n", key, *value) : std::format("{} = {}\n", key, *value);
        };

        out += std::format("format = {}\n", VERSION);
        add("name", name);
        add("description", description);
        add("source", source);

        out += "\n[process]\n";
        add("status", process.status);
        add("cmdline", process.cmdline);
        add("map", process.map);
        addNumber("pid", process.pid);
        addNumber("start-time", process.startTime);
        add("boot-id", process.bootId);

        for (auto& entry : patches) {
            if (entry.name.find_first_of("\n]") != std::string::npos)
                throw std::invalid_argument("a patch name can't contain line breaks or ]");
            out += entry.name.empty() ? "\n[patch]\n" : std::format("\n[patch {}]\n", entry.name);
            add("section", entry.section);
            add("pattern", entry.pattern);
            add("symbol", entry.symbol);
            addNumber("match", entry.match);
            addNumber("offset", entry.offset);
            addNumber("address", entry.address, true);
            add("follow", entry.follow);
            addNumber("absolute", entry.absolute, true);
            add("expect", entry.expect);
            add("patch", entry.patch);
            add("hook", entry.hook);
        }
        return out;
    }
} // namespace fatigue
