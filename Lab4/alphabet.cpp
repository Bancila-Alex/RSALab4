/*
    Person B - the alphabet and the blocks (lab feature i: setting).

    Every symbol has a numerical value: blank = 0, A = 1, ..., Z = 26.
    A block of letters a1 a2 ... ak is read as the base-27 number
        a1 * 27^(k-1) + a2 * 27^(k-2) + ... + ak.
    Example: "HI" = 8 * 27 + 9 = 225.
*/

#include "rsa.h"

// Returns the numerical value of a symbol, or -1 if the symbol is not in the alphabet.
int charToNum(char c) {
    if (c == ' ')
        return 0;                  // the blank is the first symbol
    if (c >= 'A' && c <= 'Z')
        return c - 'A' + 1;        // 'A' -> 1, 'B' -> 2, ..., 'Z' -> 26
    return -1;                     // digits, punctuation, lowercase letters, ...
}

// Returns the symbol with numerical value x (0 <= x < 27).
char numToChar(int x) {
    return ALPHABET[x];            // the value of a symbol is its position in ALPHABET
}

// Reads a block of letters as a number in base 27 (Horner's scheme).
// Example: "HI" -> 0 * 27 + 8 = 8 -> 8 * 27 + 9 = 225.
uint64_t blockToNum(const std::string& block) {
    uint64_t value = 0;
    for (char c : block)
        value = value * ALPHABET_SIZE + charToNum(c);   // shift one base-27 digit to the left and add the new one
    return value;
}

// Writes x (x < 27^length) as a block of exactly `length` letters in base 27.
// The digits are found from right to left: the last digit is x mod 27, then x is divided by 27.
// Missing leading digits stay 0, which is the blank. Example: (101, 3) -> 101 = 0*729 + 3*27 + 20 -> " CT".
std::string numToBlock(uint64_t x, int length) {
    std::string block(length, ' ');
    for (int i = length - 1; i >= 0; i--) {
        block[i] = numToChar(static_cast<int>(x % ALPHABET_SIZE));   // current last base-27 digit
        x /= ALPHABET_SIZE;                                         // remove that digit
    }
    return block;
}

// Builds a readable description of a symbol for the error messages.
static std::string describe(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    if (u >= 32 && u < 127)
        return std::string("'") + c + "'";   // printable ASCII character: show it
    return "a non-English character";         // e.g. a letter with a diacritic: it cannot be shown byte by byte
}

bool normalizeText(std::string& text, std::string& error) {
    for (size_t i = 0; i < text.size(); i++) {
        if (text[i] >= 'a' && text[i] <= 'z')
            text[i] = static_cast<char>(text[i] - 'a' + 'A');   // accept lowercase letters as uppercase ones
        if (charToNum(text[i]) == -1) {
            error = "Position " + std::to_string(i + 1) + " holds " + describe(text[i]) +
                    ", which is not in the alphabet (only blanks and the letters A-Z are allowed).";
            return false;
        }
    }
    return true;
}
