#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cstring>
#include <format>
#include <stdexcept>
#include "utils.hpp"
#include "value.hpp"

namespace fatigue::value {
    static_assert(std::endian::native == std::endian::little);

    static constexpr std::array<std::pair<std::string_view, Type>, 12> TYPES{{
        {"int8", Type::Int8}, {"int16", Type::Int16}, {"int32", Type::Int32}, {"int64", Type::Int64},
        {"uint8", Type::UInt8}, {"uint16", Type::UInt16}, {"uint32", Type::UInt32}, {"uint64", Type::UInt64},
        {"float", Type::Float}, {"double", Type::Double},
        {"utf8", Type::Utf8}, {"utf16", Type::Utf16},
    }};

    std::optional<Type> parseType(std::string_view name)
    {
        for (auto& [typeName, type] : TYPES) if (typeName == name) return type;
        return std::nullopt;
    }

    std::string_view typeName(Type type)
    {
        for (auto& [name, other] : TYPES) if (other == type) return name;
        return "";
    }

    std::string typeNames()
    {
        std::string out;
        for (auto& [name, type] : TYPES) out += (out.empty() ? "" : ", ") + std::string(name);
        return out;
    }

    size_t sizeOf(Type type)
    {
        switch (type) {
            case Type::Int8: case Type::UInt8: case Type::Utf8: return 1;
            case Type::Int16: case Type::UInt16: case Type::Utf16: return 2;
            case Type::Int32: case Type::UInt32: case Type::Float: return 4;
            case Type::Int64: case Type::UInt64: case Type::Double: return 8;
        }
        return 0;
    }

    bool isString(Type type) { return type == Type::Utf8 || type == Type::Utf16; }

    template <typename T>
    static std::vector<uint8_t> numberToBytes(std::string_view text)
    {
        T number{};
        std::from_chars_result result{};
        if constexpr (std::is_floating_point_v<T>) {
            result = std::from_chars(text.data(), text.data() + text.size(), number);
        } else {
            const bool isHex = text.starts_with("0x") || text.starts_with("0X");
            const std::string_view digits = isHex ? text.substr(2) : text;
            if (isHex && digits.starts_with('-')) throw std::invalid_argument(std::format("'{}' is not a valid number", text));
            result = std::from_chars(digits.data(), digits.data() + digits.size(), number, isHex ? 16 : 10);
        }
        if (result.ec == std::errc::result_out_of_range) throw std::invalid_argument(std::format("{} doesn't fit in this type", text));
        if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || text.empty())
            throw std::invalid_argument(std::format("'{}' is not a valid number", text));

        std::vector<uint8_t> out(sizeof(T));
        memcpy(out.data(), &number, sizeof(T));
        return out;
    }

    /** Read a character and advance, or return U+FFFD if it isn't valid UTF-8 */
    static char32_t nextUtf8(std::string_view text, size_t& i)
    {
        const uint8_t first = text[i++];
        if (first < 0x80) return first;
        const int more = first >= 0xF0 ? 3 : first >= 0xE0 ? 2 : 1;
        char32_t out = first & (0x3F >> more);
        for (int n = 0; n < more; n++, i++) {
            if (first < 0xC2 || first > 0xF4 || i >= text.size() || (text[i] & 0xC0) != 0x80) return 0xFFFD;
            out = out << 6 | (text[i] & 0x3F);
        }
        const bool overlong = (more == 2 && out < 0x800) || (more == 3 && out < 0x10000);
        return overlong || out > 0x10FFFF || (out >= 0xD800 && out < 0xE000) ? 0xFFFD : out;
    }

    static void appendUtf8(std::string& out, char32_t ch)
    {
        if (ch < 0x80) { out += static_cast<char>(ch); return; }
        const int more = ch < 0x800 ? 1 : ch < 0x10000 ? 2 : 3;
        const uint8_t first[] = {0, 0xC0, 0xE0, 0xF0};
        out += static_cast<char>(first[more] | ch >> (6 * more));
        for (int n = more - 1; n >= 0; n--) out += static_cast<char>(0x80 | (ch >> (6 * n) & 0x3F));
    }

    std::vector<uint8_t> toBytes(Type type, std::string_view text)
    {
        switch (type) {
            case Type::Int8: return numberToBytes<int8_t>(text);
            case Type::Int16: return numberToBytes<int16_t>(text);
            case Type::Int32: return numberToBytes<int32_t>(text);
            case Type::Int64: return numberToBytes<int64_t>(text);
            case Type::UInt8: return numberToBytes<uint8_t>(text);
            case Type::UInt16: return numberToBytes<uint16_t>(text);
            case Type::UInt32: return numberToBytes<uint32_t>(text);
            case Type::UInt64: return numberToBytes<uint64_t>(text);
            case Type::Float: return numberToBytes<float>(text);
            case Type::Double: return numberToBytes<double>(text);
            case Type::Utf8: case Type::Utf16: break;
        }

        if (text.empty()) throw std::invalid_argument("text can't be empty");
        std::vector<uint8_t> out;
        for (size_t i = 0; i < text.size();) {
            const size_t start = i;
            const char32_t ch = nextUtf8(text, i);
            if (ch == 0xFFFD && text.substr(start, i - start) != "\xEF\xBF\xBD") throw std::invalid_argument("text is not valid UTF-8");
            if (type == Type::Utf8) {
                out.insert(out.end(), text.begin() + start, text.begin() + i);
                continue;
            }
            auto add = [&](char32_t unit) { out.push_back(unit & 0xFF); out.push_back(unit >> 8); };
            if (ch < 0x10000) add(ch);
            else { add(0xD800 + ((ch - 0x10000) >> 10)); add(0xDC00 + ((ch - 0x10000) & 0x3FF)); }
        }
        return out;
    }

    template <typename T>
    static std::string numberToText(const std::vector<uint8_t>& data)
    {
        T number{};
        if (data.size() < sizeof(T)) return "";
        memcpy(&number, data.data(), sizeof(T));
        // Unary plus, so that int8 is not a character
        return std::format("{}", +number);
    }

    std::string toText(Type type, const std::vector<uint8_t>& data)
    {
        switch (type) {
            case Type::Int8: return numberToText<int8_t>(data);
            case Type::Int16: return numberToText<int16_t>(data);
            case Type::Int32: return numberToText<int32_t>(data);
            case Type::Int64: return numberToText<int64_t>(data);
            case Type::UInt8: return numberToText<uint8_t>(data);
            case Type::UInt16: return numberToText<uint16_t>(data);
            case Type::UInt32: return numberToText<uint32_t>(data);
            case Type::UInt64: return numberToText<uint64_t>(data);
            case Type::Float: return numberToText<float>(data);
            case Type::Double: return numberToText<double>(data);
            case Type::Utf8: return std::string(data.begin(), std::find(data.begin(), data.end(), 0));
            case Type::Utf16: break;
        }

        std::string out;
        auto unit = [&](size_t i) -> char32_t { return i + 1 < data.size() ? data[i] | data[i + 1] << 8 : 0; };
        for (size_t i = 0; unit(i) != 0; i += 2) {
            char32_t ch = unit(i);
            if (ch >= 0xD800 && ch < 0xDC00 && unit(i + 2) >= 0xDC00 && unit(i + 2) < 0xE000) {
                ch = 0x10000 + ((ch - 0xD800) << 10) + (unit(i + 2) - 0xDC00);
                i += 2;
            } else if (ch >= 0xD800 && ch < 0xE000) {
                ch = 0xFFFD;
            }
            appendUtf8(out, ch);
        }
        return out;
    }

    std::string toHex(std::string_view text)
    {
        const size_t colon = text.find(':');
        if (colon == std::string_view::npos) return std::string(text);
        const auto type = parseType(text.substr(0, colon));
        if (!type) throw std::invalid_argument(std::format("'{}' is not a type, use one of: {}", text.substr(0, colon), typeNames()));
        const std::vector<uint8_t> bytes = toBytes(*type, text.substr(colon + 1));
        return hex::toPrettyHex(bytes.data(), bytes.size());
    }

    std::vector<int64_t> parseOffsets(std::string_view text)
    {
        std::vector<int64_t> out;
        while (true) {
            const size_t comma = text.find(',');
            const std::string item = string::compact(text.substr(0, comma));
            const bool negative = item.starts_with('-');
            // Parse without the sign, so that negative hex works too
            const std::vector<uint8_t> bytes = toBytes(Type::UInt32, std::string_view(item).substr(negative));
            uint32_t offset = 0;
            memcpy(&offset, bytes.data(), sizeof(offset));
            out.push_back(negative ? -int64_t(offset) : int64_t(offset));
            if (comma == std::string_view::npos) return out;
            text.remove_prefix(comma + 1);
        }
    }
} // namespace fatigue::value
