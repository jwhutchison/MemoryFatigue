#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/**
 * Typed values as text, like int32:1337, float:0.5 or utf16:Hello
 * Everything is little endian, like the processes we can work with
 */
namespace fatigue::value {
    enum class Type {
        Int8, Int16, Int32, Int64,
        UInt8, UInt16, UInt32, UInt64,
        Float, Double,
        Utf8, Utf16,
    };

    /** Get a type by name, e.g. "int32" */
    std::optional<Type> parseType(std::string_view name);
    std::string_view typeName(Type type);
    /** Names of all types, separated by commas */
    std::string typeNames();

    /** Size in bytes of a value, or of one unit for strings */
    size_t sizeOf(Type type);
    bool isString(Type type);

    /**
     * Convert a value to bytes. Numbers can be decimal, or hex if they aren't negative
     * @throws std::invalid_argument if it isn't valid or doesn't fit
     */
    std::vector<uint8_t> toBytes(Type type, std::string_view text);

    /** Convert the start of data to text. Strings end at the first null */
    std::string toText(Type type, const std::vector<uint8_t>& data);

    /**
     * Convert type:value to a hex string. Anything without a type is returned as it is
     * @throws std::invalid_argument if the type or value isn't valid
     */
    std::string toHex(std::string_view text);

    /**
     * Parse a list of offsets for following pointers, e.g. "0x10,-8,0"
     * @throws std::invalid_argument
     */
    std::vector<int64_t> parseOffsets(std::string_view text);
} // namespace fatigue::value
