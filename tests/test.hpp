#pragma once

#include <functional>
#include <iostream>
#include <string>
#include <vector>

/** A very small test runner, so that building the tests doesn't need any dependencies */
namespace test {
    struct Case { std::string name; std::function<void()> run; };
    inline std::vector<Case> cases;
    inline int failures = 0;

    struct Register { Register(std::string name, std::function<void()> run) { cases.push_back({name, run}); } };

    inline int runAll()
    {
        for (auto& test : cases) {
            int before = failures;
            try {
                test.run();
            } catch (const std::exception& e) {
                failures++;
                std::cerr << "  unexpected exception: " << e.what() << std::endl;
            }
            std::cerr << (failures == before ? "ok   " : "FAIL ") << test.name << std::endl;
        }
        return failures == 0 ? 0 : 1;
    }
}

#define TEST(name) \
    static void name(); \
    static test::Register register_##name(#name, name); \
    static void name()

#define CHECK(...) \
    do { if (!(__VA_ARGS__)) { \
        test::failures++; \
        std::cerr << "  " << __FILE__ << ":" << __LINE__ << ": " << #__VA_ARGS__ << std::endl; \
    } } while (0)

#define CHECK_THROWS(type, ...) \
    do { bool threw = false; try { __VA_ARGS__; } catch (const type&) { threw = true; } CHECK(threw && #__VA_ARGS__); } while (0)
