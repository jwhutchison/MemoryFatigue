#include <format>
#include "json.hpp"

namespace fatigue::json {
    /** Get the length of the valid UTF-8 character at the start of a string, or 0 if there isn't one */
    static size_t utf8Length(std::string_view str)
    {
        auto byte = [&](size_t i) { return i < str.size() ? static_cast<uint8_t>(str[i]) : 0; };
        auto continues = [&](size_t i) { return (byte(i) & 0xC0) == 0x80; };
        const uint8_t first = byte(0), second = byte(1);

        if (first < 0x80) return 1;
        if (first >= 0xC2 && first <= 0xDF) return continues(1) ? 2 : 0;
        if (first >= 0xE0 && first <= 0xEF) {
            if (first == 0xE0 && second < 0xA0) return 0; // overlong
            if (first == 0xED && second > 0x9F) return 0; // surrogate
            return continues(1) && continues(2) ? 3 : 0;
        }
        if (first >= 0xF0 && first <= 0xF4) {
            if (first == 0xF0 && second < 0x90) return 0; // overlong
            if (first == 0xF4 && second > 0x8F) return 0; // past the end of Unicode
            return continues(1) && continues(2) && continues(3) ? 4 : 0;
        }
        return 0;
    }

    std::string quote(std::string_view str)
    {
        std::string out = "\"";
        for (size_t i = 0; i < str.size();) {
            const size_t length = utf8Length(str.substr(i));
            const uint8_t ch = str[i];
            if (length == 0) out += "\\ufffd";
            else if (ch == '"' || ch == '\\') { out += '\\'; out += ch; }
            else if (ch == '\n') out += "\\n";
            else if (ch < 0x20 || ch == 0x7F) out += std::format("\\u{:04x}", ch);
            else out += str.substr(i, length);
            i += length == 0 ? 1 : length;
        }
        return out + "\"";
    }

    void Array::add(const Object& value) { m_values.push_back(value.toString()); }

    void Array::addNumber(const std::string& value)
    {
        const bool isNumber = !value.empty() && value.find_first_not_of("0123456789+-.e") == std::string::npos;
        m_values.push_back(isNumber ? value : quote(value));
    }

    std::string Array::toString() const
    {
        std::string out = "[";
        for (auto& value : m_values) {
            if (out.size() > 1) out += ",";
            out += value;
        }
        return out + "]";
    }

    Object& Object::addRaw(std::string_view key, std::string value)
    {
        m_values.emplace_back(key, std::move(value));
        return *this;
    }

    std::string Object::toString() const
    {
        std::string out = "{";
        for (auto& [key, value] : m_values) {
            if (out.size() > 1) out += ",";
            out += quote(key) + ":" + value;
        }
        return out + "}";
    }
} // namespace fatigue::json
