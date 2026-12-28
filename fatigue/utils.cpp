#include <cctype>
#include <cstring>
#include <stdexcept>
#include "utils.hpp"

namespace fatigue {
    namespace search {
        Pattern parsePattern(std::string_view hex)
        {
            std::vector<std::string> in = hex::split(hex);

            if (in.empty())
                return Pattern();

            Pattern out;
            out.bytes.reserve(in.size());

            for (auto& byte : in) {
                if (byte == "??") {
                    out.bytes.push_back(0);
                    out.mask += "?";
                } else {
                    out.bytes.push_back(static_cast<uint8_t>(std::stoi(byte, nullptr, 16)));
                    out.mask += ".";
                }
            }

            return out;
        }


        std::vector<uintptr_t> search(const void* haystack, size_t haystackSize,
                                      const void* needle, size_t needleSize,
                                      std::string_view mask, bool first)
        {
            std::vector<uintptr_t> found = {};

            if (!mask.empty() && mask.at(0) == '?')
                throw std::invalid_argument("Mask should not start with a wildcard");

            if (!haystack || !needle || haystackSize < 1 || needleSize < 1)
                return found;

            if (needleSize > haystackSize)
                return found;

            const uint8_t* h = static_cast<const uint8_t*>(haystack);
            const uint8_t* n = static_cast<const uint8_t*>(needle);

            // Last position where the whole needle still fits
            const size_t last = haystackSize - needleSize;

            for (size_t i = 0; i <= last; i++)
            {
                // The first byte is never a wildcard, so jump straight to the next place it appears
                const void* next = std::memchr(h + i, n[0], last - i + 1);
                if (!next) break;
                i = static_cast<const uint8_t*>(next) - h;

                size_t j = 1;
                while (j < needleSize && ((j < mask.size() && mask[j] == '?') || n[j] == h[i + j])) j++;

                if (j == needleSize) {
                    found.push_back(i);
                    if (first) return found;
                }
            }

            return found;
        }
    } // namespace search

    namespace string {
        std::string toUpper(std::string_view str)
        {
            std::string out = std::string(str);
            std::transform(out.cbegin(), out.cend(), out.begin(), ::toupper);
            return out;
        }

        std::string toLower(std::string_view str)
        {
            std::string out = std::string(str);
            std::transform(out.cbegin(), out.cend(), out.begin(), ::tolower);
            return out;
        }

        std::string trim(std::string_view str)
        {
            std::string out = std::string(str);

            out.erase(out.begin(), std::find_if(out.begin(), out.end(), [](unsigned char ch) {
                return ch > ' ' && ch != 0x7F; // anything above is part of a UTF-8 character
            }));
            out.erase(std::find_if(out.rbegin(), out.rend(), [](unsigned char ch) {
                return ch > ' ' && ch != 0x7F; // anything above is part of a UTF-8 character
            }).base(), out.end());

            return out;
        }

        std::string compact(std::string_view str)
        {
            std::string out = string::trim(str);
            out.erase(std::remove_if(out.begin(), out.end(), isspace), out.end());
            return out;
        }
    } // namespace string


    namespace hex {
        bool matches(const std::vector<uint8_t>& data, std::string_view hex)
        {
            const search::Pattern pattern = search::parsePattern(hex);
            if (pattern.bytes.empty() || pattern.bytes.size() != data.size()) return false;
            for (size_t i = 0; i < data.size(); i++) {
                if (pattern.mask[i] != '?' && pattern.bytes[i] != data[i]) return false;
            }
            return true;
        }

        bool isValid(std::string_view hex, bool strict)
        {
            // Remove spaces (so that count is accurate)
            std::string in = string::compact(hex);

            // Must be an even number of characters
            if (in.empty() || in.size() % 2 != 0) return false;

            // Must not contain wildcards if strict
            if (strict && in.find('?') != std::string::npos) return false;

            // Must contain only valid hex characters
            std::string allowed = "0123456789ABCDEFabcdef?";
            if (in.find_first_not_of(allowed) != std::string::npos) return false;

            // Do any necessary checks on pairs of characters
            for (size_t i = 0; i < in.length(); i += 2) {
                std::string pair = in.substr(i, 2);
                // ? must be in pairs, so single ? is invalid
                if (std::count(pair.begin(), pair.end(), '?') == 1)
                    return false;
            }

            return true;
        }

        std::vector<std::string> split(std::string_view hex)
        {
            if (!isValid(hex))
                return {};

            // remove spaces
            std::string in = string::compact(hex);

            // Split into pairs of characters
            std::vector<std::string> out;
            out.reserve(in.size() / 2);

            for (size_t i = 0; i < in.length(); i += 2) {
                out.push_back(in.substr(i, 2));
            }

            return out;
        }

        std::string prettify(std::string_view hex)
        {
            if (!isValid(hex))
                return "";

            std::string in = string::toUpper(string::compact(hex));

            std::string out;
            out.reserve(in.size() + in.size() / 2);
            // Add spaces between each byte
            for (std::size_t i = 0; i < in.size(); i += 2) {
                out += in.substr(i, 2) + " ";
            }

            return string::trim(out);
        }

        std::string toAscii(const void* data, const std::size_t length)
        {
            if (!data || length == 0)
                return "";

            const uint8_t* bytes = static_cast<uint8_t const*>(data);

            std::string out;
            out.reserve(length);
            // For each byte, if printable, add to result, else add '.'
            for (std::size_t i = 0; i < length; ++i) {
                out += std::isprint(bytes[i]) ? static_cast<char>(bytes[i]) : '.';
            }

            return out;
        }

        std::string toHex(const void* data, const std::size_t length)
        {
            if (!data || length == 0)
                return "";

            const uint8_t* bytes = static_cast<uint8_t const*>(data);
            const char* hexmap = "0123456789ABCDEF";

            std::string hex;
            hex.reserve(length * 2);
            for (std::size_t i = 0; i < length; ++i) {
                hex.push_back(hexmap[(bytes[i] & 0xF0) >> 4]); // high nibble
                hex.push_back(hexmap[(bytes[i] & 0x0F)]);      // low nibble
            }
            return hex;
        }

        std::vector<uint8_t> parse(std::string_view hex)
        {
            // Must be actual hex, no wildcards
            if (!isValid(hex, true))
                return {};

            // Convert each byte pair to a byte data
            std::vector<std::string> in = split(hex);

            std::vector<uint8_t> out;
            out.reserve(in.size());
            for (auto& byte : in)
            {
                out.push_back(static_cast<uint8_t>(std::stoi(byte, nullptr, 16)));
            }

            return out;
        }

        std::vector<uint8_t> parse(const void* data, const std::size_t length)
        {
            if (!data || length == 0)
                return {};

            const uint8_t* bytes = static_cast<uint8_t const*>(data);

            std::vector<uint8_t> out;
            out.reserve(length);
            for (std::size_t i = 0; i < length; ++i) {
                out.push_back(bytes[i]);
            }

            return out;
        }

        std::string dump(const void* data, std::size_t length, unsigned long long startAddress, std::size_t rowSize, bool showASCII)
        {
            if (!data || length == 0 || rowSize == 0)
                return "";

            const uint8_t *bytes = static_cast<const uint8_t *>(data);

            std::string out;

            for (size_t i = 0; i < length; i += rowSize)
            {
                // Format to hex digit, with constant width
                std::string label = std::format("{:#0{}x}:", i + startAddress, sizeof(size_t) + 2);
                // Format to ascii string, with constant width
                std::string ascii = showASCII ? toAscii(&bytes[i], std::min(rowSize, length - i)) : "";

                out += std::format(
                    "{}  {:{}s} {}\n",
                    // offset
                    color::colorize(color::Color::Dim, label),
                    // hex
                    toPrettyHex(&bytes[i], std::min(rowSize, length - i)),
                    // hex padding (sets width of field)
                    rowSize * 3,
                    // ascii
                    color::colorize(color::Color::Dim, ascii)
                );
            }

            return out;
        }
    } // namespace hex
}
