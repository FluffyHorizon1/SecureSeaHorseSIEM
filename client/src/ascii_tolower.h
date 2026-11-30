#ifndef SEAHORSE_ASCII_TOLOWER_H
#define SEAHORSE_ASCII_TOLOWER_H

#include <cctype>

// std::tolower takes and returns int. A negative char is undefined, and
// assigning that int back to char is C4244 under MSVC /W4.
inline char seahorse_ascii_tolower(unsigned char c) {
    return static_cast<char>(std::tolower(c));
}

#endif
