# SIEM_WERROR: -Wall -Wextra -Werror, or /W4 /WX on MSVC.
# Default OFF so a local build is not blocked by a new warning. CI passes
# -DSIEM_WERROR=ON.
#
# ENABLE_WERROR is the older name from the v5.1 roadmap and means the same
# thing. Either switch turns the strict flags on.

include_guard(GLOBAL)

option(SIEM_WERROR
    "Treat warnings as errors (-Wall -Wextra -Werror, or /W4 /WX on MSVC)"
    OFF)
option(ENABLE_WERROR "Deprecated alias of SIEM_WERROR" OFF)

if(ENABLE_WERROR)
    set(SIEM_WERROR ON)
endif()

# Directory-scoped. The superbuild calls this so tests and the fuzz target
# pick up the flags. Standalone server/ and client/ apply the same flags
# themselves, and they keep -Wall -Wextra (or /W3) when the option is off.
function(siem_apply_warning_flags)
    if(NOT SIEM_WERROR)
        return()
    endif()
    if(MSVC)
        # /W4 is the practical MSVC counterpart of -Wall -Wextra. /WX fails
        # the build the way -Werror does.
        add_compile_options(/W4 /WX)
    else()
        add_compile_options(-Wall -Wextra -Werror)
        # GCC 13's libstdc++ <regex> (bits/regex_automaton.h, via
        # std::function) reports a false -Wmaybe-uninitialized when the
        # TU is compiled at -O2 with -fsanitize=address,undefined. The
        # diagnostic is in the standard library; a -O2 -Werror build
        # without sanitizers is clean. Demote only that warning, and only
        # for that combination, so a real maybe-uninitialized in this tree
        # still fails the unsanitized jobs.
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_FLAGS MATCHES "fsanitize=")
            add_compile_options(-Wno-error=maybe-uninitialized)
        endif()
    endif()
endfunction()
