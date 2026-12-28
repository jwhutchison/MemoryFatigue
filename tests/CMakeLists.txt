# Library tests: pure functions, then memory access against forked child processes
foreach(name unit process hook)
    add_executable(test_${name} test_${name}.cpp $<TARGET_OBJECTS:fatigue_objects>)
    add_test(NAME ${name} COMMAND test_${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
endforeach()

# CLI tests: run the real executable against dummy processes
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
    # Not sanitized, and with fixed PIE settings, because these are what gets inspected
    foreach(name target target_nopie)
        add_executable(${name} target.cpp target_extra.cpp)
        target_compile_options(${name} PRIVATE -O0 -fno-sanitize=all)
        target_link_options(${name} PRIVATE -fno-sanitize=all)
    endforeach()
    target_compile_options(target PRIVATE -fPIE)
    target_link_options(target PRIVATE -pie)
    target_compile_options(target_nopie PRIVATE -fno-pie)
    target_link_options(target_nopie PRIVATE -no-pie)

    # One test per class, so that ctest can run them in parallel
    foreach(name Reading Patching Patterns Finding Selecting Json Undo Apply Sections Values Follow Scan Narrow Pointers Hooks Elf Errors)
        add_test(
            NAME cli_${name}
            COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/test_cli.py ${name}
        )
        set_tests_properties(cli_${name} PROPERTIES
            TIMEOUT 60
            ENVIRONMENT "FATIGUE=$<TARGET_FILE:fatigue>;TARGET=$<TARGET_FILE:target>;TARGET_NOPIE=$<TARGET_FILE:target_nopie>"
        )
    endforeach()
else()
    message(WARNING "Python 3 not found, skipping the CLI tests")
endif()
