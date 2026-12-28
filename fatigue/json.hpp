#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/**
 * A minimal JSON writer (there is no parser)
 * Addresses should be added as hex strings, because many JSON parsers can't represent all 64 bit integers
 */
namespace fatigue::json {
    /** Quote and escape a string. Invalid UTF-8 (possible in process names and paths) is replaced with U+FFFD */
    std::string quote(std::string_view str);

    class Object;

    class Array {
        std::vector<std::string> m_values;
    public:
        void add(std::string_view value) { m_values.push_back(quote(value)); }
        void add(const Object& value);
        /** Add a number that is already text. Anything JSON has no number for (infinity) is added as a string */
        void addNumber(const std::string& value);
        std::string toString() const;
    };

    /** An object that keeps its keys in the order they were added */
    class Object {
        std::vector<std::pair<std::string, std::string>> m_values;
        Object& addRaw(std::string_view key, std::string value);
    public:
        Object& add(std::string_view key, std::string_view value) { return addRaw(key, quote(value)); }
        Object& add(std::string_view key, const char* value) { return addRaw(key, quote(value)); }
        Object& add(std::string_view key, int64_t value) { return addRaw(key, std::to_string(value)); }
        Object& add(std::string_view key, bool value) { return addRaw(key, value ? "true" : "false"); }
        Object& add(std::string_view key, const Object& value) { return addRaw(key, value.toString()); }
        Object& add(std::string_view key, const Array& value) { return addRaw(key, value.toString()); }
        std::string toString() const;
    };
} // namespace fatigue::json
