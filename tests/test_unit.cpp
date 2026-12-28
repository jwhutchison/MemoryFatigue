#include <random>
#include "fatigue.hpp"
#include "test.hpp"

using namespace fatigue;
using Matches = std::vector<uintptr_t>;
using Bytes = std::vector<uint8_t>;

static Matches find(const Bytes& haystack, std::string_view pattern, bool first = false)
{
    return search::search(haystack.data(), haystack.size(), pattern, first);
}

TEST(hex_validation)
{
    CHECK(hex::isValid("AA bb 0C"));
    CHECK(hex::isValid("AA ?? 0C"));
    CHECK(!hex::isValid("AA ?? 0C", true));
    CHECK(!hex::isValid("9"));
    CHECK(!hex::isValid("AA B"));
    CHECK(!hex::isValid("A? BB"));
    CHECK(!hex::isValid("GG"));
    CHECK(!hex::isValid(""));
}

TEST(hex_conversion)
{
    CHECK(hex::parse("de AD be") == Bytes{0xDE, 0xAD, 0xBE});
    CHECK(hex::parse("DE A").empty());
    CHECK(hex::prettify("dead be") == "DE AD BE");
    uint16_t value = 0xBBAA;
    CHECK(hex::toHex(value) == "AABB");
    Bytes text{'o', 'k', 0x00, 0xFF};
    CHECK(hex::toAscii(text.data(), text.size()) == "ok..");
}

TEST(search_simple)
{
    CHECK(find({1, 2, 3, 1, 2}, "01 02") == Matches{0, 3});
    CHECK(find({1, 2, 3, 1, 2}, "01 02", true) == Matches{0});
    CHECK(find({1, 1, 1}, "01 01") == Matches{0, 1});
    CHECK(find({1, 2, 3}, "04").empty());
}

TEST(search_match_starting_under_a_wildcard)
{
    CHECK(find({0xC1, 0xC1, 0x00, 0xC3}, "C1 ?? C3") == Matches{1});
}

TEST(search_stays_inside_the_haystack)
{
    CHECK(find({0, 0, 0xAA}, "AA ?? ??").empty());
    CHECK(find({0xAA}, "AA BB").empty());
    CHECK(find({0, 0xAA, 0xBB}, "AA BB") == Matches{1});
}

TEST(search_agrees_with_brute_force)
{
    std::mt19937 random(1234);
    for (int round = 0; round < 5000; round++) {
        // Few distinct values, so that there are lots of partial and overlapping matches
        Bytes haystack(random() % 40 + 1), needle(random() % 5 + 1);
        for (auto& byte : haystack) byte = random() % 3;
        for (auto& byte : needle) byte = random() % 3;
        std::string mask(needle.size(), '.');
        for (size_t i = 1; i < mask.size(); i++) if (random() % 3 == 0) mask[i] = '?';

        Matches expected;
        for (size_t i = 0; i + needle.size() <= haystack.size(); i++) {
            bool match = true;
            for (size_t j = 0; j < needle.size(); j++) match &= mask[j] == '?' || haystack[i + j] == needle[j];
            if (match) expected.push_back(i);
        }
        CHECK(search::search(haystack.data(), haystack.size(), needle.data(), needle.size(), mask) == expected);
    }
}

TEST(trim_keeps_utf8)
{
    CHECK(string::trim(std::string_view(" \t\0a b\n\0", 8)) == "a b");
    CHECK(string::trim(" \xC3\xA9 ") == "\xC3\xA9");
    CHECK(string::trim(" \n").empty());
}

TEST(hex_matches)
{
    CHECK(hex::matches({1, 2, 3}, "01 02 03"));
    CHECK(hex::matches({1, 2, 3}, "?? 02 ??"));
    CHECK(!hex::matches({1, 2, 3}, "01 02"));
    CHECK(!hex::matches({1, 2, 3}, "01 02 04"));
    CHECK(!hex::matches({}, ""));
}

TEST(typed_values)
{
    CHECK(value::toHex("AA ??") == "AA ??");
    CHECK(value::toHex("int16:-2") == "FE FF");
    CHECK(value::toHex("uint32:0xDEADBEEF") == "EF BE AD DE");
    CHECK(value::toHex("float:60") == "00 00 70 42");
    CHECK(value::toHex("utf16:a:b") == "61 00 3A 00 62 00");
    for (auto bad : {"int8:200", "uint8:-1", "int32:", "int32: 1", "int32:1x", "int32:0x", "float:abc", "utf8:", "utf8:\xFF", "utf16:\xC0\x80",
                     "utf8:\xED\xA0\x80", "utf8:\xE2\x82", ":1", "INT8:1"})
        CHECK_THROWS(std::invalid_argument, value::toHex(bad));
    for (auto text : {"a", "\xC3\xA9", "\xE2\x82\xAC", "\xF0\x9F\x98\x80x"})
        CHECK(value::toText(value::Type::Utf16, value::toBytes(value::Type::Utf16, text)) == text);
    CHECK(value::toText(value::Type::Utf16, {0x00, 0xD8, 0x41, 0x00}) == "\xEF\xBF\xBD\x41"); // half a pair
    CHECK(value::toText(value::Type::Int8, {0xFF}) == "-1");
    CHECK(value::toText(value::Type::Float, value::toBytes(value::Type::Float, "0.1")) == "0.1");
    CHECK(value::parseOffsets("0x10, -8,0") == std::vector<int64_t>{16, -8, 0});
}

TEST(json_strings)
{
    CHECK(json::quote("a\"b\\c\n\x01") == "\"a\\\"b\\\\c\\n\\u0001\"");
    CHECK(json::quote("\xC3\xA9") == "\"\xC3\xA9\"");
    for (auto bad : {"\xFF", "\xC3", "\xE0\x80\x80", "\xED\xA0\x80", "\xF4\x90\x80\x80"})
        CHECK(json::quote(bad).starts_with("\"\\ufffd"));
}

static const std::string PATCH_FILE = R"(# A comment
format = 1
name = Autoloot = on
source = https://example.com/#anchor

[process]
status = game.exe

[patch first one]
section = .text
pattern = C6 86 ?? ??
match = 2
offset = -0x10
expect = 0?
patch = 00

[patch]
address = 0x100
patch = 90 90
)";

static std::string replaced(std::string text, const std::string& from, const std::string& to)
{
    return text.replace(text.find(from), from.size(), to);
}

TEST(patch_file_round_trip)
{
    const std::string text = replaced(PATCH_FILE, "0?", "?? 01");
    PatchFile file = PatchFile::parse(text);
    CHECK(file.name == "Autoloot = on");
    CHECK(file.source == "https://example.com/#anchor");
    CHECK(file.patches.size() == 2);
    CHECK(file.patches.at(0).name == "first one");
    CHECK(file.patches.at(0).offset == -16);
    CHECK(file.patches.at(1).address == 0x100u);
    CHECK(PatchFile::parse(file.toString()).toString() == file.toString());
    CHECK(PatchFile::parse(replaced(text, "\nname", "\r\nname")).name == file.name);
}

TEST(patch_file_symbol)
{
    PatchFile file = PatchFile::parse("format = 1\n[process]\nstatus = a\n[patch]\nsymbol = demo::add(int, int)+0x4\noffset = 2\npatch = 90\n");
    CHECK(file.patches.at(0).symbol == "demo::add(int, int)+0x4");
    CHECK(PatchFile::parse(file.toString()).patches.at(0).symbol == file.patches.at(0).symbol);
}

TEST(patch_file_is_strict)
{
    const std::string good = replaced(PATCH_FILE, "0?", "00");
    CHECK(PatchFile::parse(good).patches.size() == 2);
    auto rejects = [&](const std::string& from, const std::string& to) {
        bool threw = false;
        try { PatchFile::parse(replaced(good, from, to)); } catch (const std::invalid_argument&) { threw = true; }
        if (!threw) std::cerr << "  accepted: " << from << " -> " << to << std::endl;
        CHECK(threw);
    };
    rejects("format = 1", "format = 2");
    rejects("format = 1\n", "");
    rejects("name", "nmae");
    rejects("name", "format");
    rejects("[process]", "[proces]");
    rejects("[process]", "[process");
    rejects("[patch]", "[process]");
    rejects("status = game.exe", "");
    rejects("status = game.exe", "status = a\ncmdline = b");
    rejects("status = game.exe", "pid = 1");
    rejects("status = game.exe", "pid = 1\nstart-time = 2\nboot-id = 3");
    rejects("address = 0x100", "");
    rejects("address = 0x100", "address = 0x100\npattern = AA");
    rejects("address = 0x100", "address = 0x100\noffset = 1");
    rejects("address = 0x100", "address = -1");
    rejects("address = 0x100", "address = 0x-1");
    rejects("address = 0x100", "address = 100z");
    rejects("address = 0x100", "address = 0x10000000000000000");
    rejects("address = 0x100", "address = 0xFFFFFFFFFFFFFFFF");
    rejects("match = 2", "match = 0x100000001");
    rejects("address = 0x100", "absolute = 0x100");
    rejects("address = 0x100", "symbol = main\naddress = 1");
    rejects("section = .text\npattern = C6 86 ?? ??", "section = .text\nsymbol = main");
    rejects("match = 2", "match = 0");
    rejects("offset = -0x10", "offset = 0x100000000");
    rejects("C6 86", "?? 86");
    rejects("patch = 90 90", "patch = 90 9");
    rejects("patch = 90 90", "patch = 90 ??");
    rejects("patch = 90 90", "patch =");
    rejects("patch = 90 90", "");
}

int main() { return test::runAll(); }
