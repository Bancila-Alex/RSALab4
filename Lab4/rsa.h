/*
    Lab 4 - RSA public key cryptosystem.
    Shared header, written by both team members together.

    It fixes the setting of the lab (the alphabet and the block sizes), the two key
    structures, and the declaration of every function, so that Person A and Person B
    can work on their own .cpp files at the same time.

    Setting:
        - alphabet of 27 symbols: blank = 0, A = 1, B = 2, ..., Z = 26;
        - a plaintext is cut into blocks of K letters, a ciphertext is written in blocks of L letters;
        - a block of letters is read as a number written in base 27;
        - the modulus n must satisfy 27^K < n < 27^L, so that:
            * every plaintext block m (m < 27^K) is smaller than n and survives "mod n";
            * every ciphertext number c (c < n) is smaller than 27^L, so it fits in L letters.

    RSA in one paragraph:
        Choose two distinct primes p and q, let n = p * q and phi(n) = (p - 1) * (q - 1).
        Choose e with 1 < e < phi(n) and gcd(e, phi(n)) = 1, and compute d = e^(-1) mod phi(n).
        Public key: (n, e).   Private key: d (together with p, q).
        Encryption of a block m:  c = m^e mod n.
        Decryption of a block c:  m = c^d mod n.
*/

#pragma once

#include <cstdint>
#include <ostream>
#include <string>

// ------------------------------------------------------------------------------------------------
// Setting (lab feature i)
// ------------------------------------------------------------------------------------------------

// The 27 symbols, in order: the position of a symbol in this string is its numerical value.
inline constexpr char ALPHABET[] = " ABCDEFGHIJKLMNOPQRSTUVWXYZ";
inline constexpr int ALPHABET_SIZE = 27;

inline constexpr int K = 2;   // letters per plaintext block
inline constexpr int L = 3;   // letters per ciphertext block

// base^exponent, computed by the compiler (used only for the two limits below).
constexpr uint64_t power(uint64_t base, int exponent) {
    uint64_t result = 1;
    for (int i = 0; i < exponent; i++)
        result *= base;
    return result;
}

inline constexpr uint64_t PLAIN_BLOCK_LIMIT = power(ALPHABET_SIZE, K);    // 27^2 = 729   (n must be bigger)
inline constexpr uint64_t CIPHER_BLOCK_LIMIT = power(ALPHABET_SIZE, L);   // 27^3 = 19683 (n must be smaller)

// ------------------------------------------------------------------------------------------------
// Keys
// ------------------------------------------------------------------------------------------------

// Public key: everybody may know it; it is used for encryption.
struct PublicKey {
    uint64_t n = 0;   // modulus, n = p * q
    uint64_t e = 0;   // encryption exponent, gcd(e, phi(n)) = 1
};

// Private key: only the owner knows it; it is used for decryption.
struct PrivateKey {
    uint64_t n = 0;   // modulus (the same n as in the public key)
    uint64_t d = 0;   // decryption exponent, e * d = 1 (mod phi(n))
    uint64_t p = 0;   // the two secret primes, kept only so that they can be displayed
    uint64_t q = 0;
};

// ------------------------------------------------------------------------------------------------
// Person B: alphabet and blocks (alphabet.cpp)
// ------------------------------------------------------------------------------------------------

int         charToNum(char c);                        // ' ' -> 0, 'A' -> 1, ..., 'Z' -> 26, anything else -> -1
char        numToChar(int x);                         // 0 -> ' ', 1 -> 'A', ..., 26 -> 'Z'
uint64_t    blockToNum(const std::string& block);     // base 27: "HI" -> 8 * 27 + 9 = 225
std::string numToBlock(uint64_t x, int length);       // inverse: (225, 2) -> "HI", (101, 3) -> " CT"

// Turns lowercase letters into uppercase ones, then checks that every symbol is in the alphabet.
// Used by both validations. Returns false and writes the reason into error otherwise.
bool        normalizeText(std::string& text, std::string& error);

// ------------------------------------------------------------------------------------------------
// Person A: number theory (rsa_math.cpp)
// ------------------------------------------------------------------------------------------------

uint64_t modPow(uint64_t base, uint64_t exponent, uint64_t mod);   // base^exponent mod mod (square-and-multiply)
uint64_t gcd(uint64_t a, uint64_t b);                              // greatest common divisor (Euclid)
uint64_t modInverse(uint64_t a, uint64_t m);                       // a^(-1) mod m (extended Euclid), 0 if it does not exist
bool     isPrime(uint64_t x);                                      // primality test by trial division
uint64_t randomInRange(uint64_t low, uint64_t high);               // uniformly random integer in [low, high]
uint64_t randomPrime(uint64_t low, uint64_t high);                 // random prime in [low, high]

// ------------------------------------------------------------------------------------------------
// Person A: key generation (keys.cpp) - lab feature ii
// ------------------------------------------------------------------------------------------------

// Builds both keys from chosen p, q and e (computes n, phi(n) and d).
void buildKeys(uint64_t p, uint64_t q, uint64_t e, PublicKey& pub, PrivateKey& priv);

// Generates a random key pair: random primes p and q, and a random e in the required interval.
void generateKeys(PublicKey& pub, PrivateKey& priv);

// ------------------------------------------------------------------------------------------------
// Person B: encryption (encrypt.cpp) - lab feature iii
// ------------------------------------------------------------------------------------------------

// Checks a plaintext and turns lowercase letters into uppercase ones.
// Returns false and writes the reason into error if the plaintext is not valid.
bool validatePlaintext(std::string& text, std::string& error);

// Encrypts a valid plaintext with the public key.
// If trace is not null, every block is also written to it step by step.
std::string encrypt(const std::string& plaintext, const PublicKey& pub, std::ostream* trace = nullptr);

// ------------------------------------------------------------------------------------------------
// Person A: decryption (decrypt.cpp) - lab feature iv
// ------------------------------------------------------------------------------------------------

// Checks a ciphertext against the private key and turns lowercase letters into uppercase ones.
// Returns false and writes the reason into error if the ciphertext is not valid.
bool validateCiphertext(std::string& text, const PrivateKey& priv, std::string& error);

// Decrypts a valid ciphertext with the private key.
// If trace is not null, every block is also written to it step by step.
std::string decrypt(const std::string& ciphertext, const PrivateKey& priv, std::ostream* trace = nullptr);
