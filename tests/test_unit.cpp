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

int main() { return test::runAll(); }
