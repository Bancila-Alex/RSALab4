/*
    Person A - decryption with the private key (lab feature iv).

    Ciphertext validation, using the private key (n, d):
        1. The ciphertext must not be empty.
        2. Lowercase letters are turned into uppercase ones; every symbol must be a blank or A-Z.
        3. The length must be a multiple of L (every ciphertext block has L letters).
        4. Every L-letter block c must satisfy c < n, because encryption only produces numbers mod n.
        5. Every block must decrypt to m < 27^K, because encryption only encrypts K-letter blocks.
    A ciphertext produced by encrypt() with the matching public key always passes.

    RSA decryption with the private key (n, d):
        1. Cut the ciphertext into blocks of L letters.
        2. For every block: c = blockToNum(block), m = c^d mod n, write m as a block of K letters.
        3. The plaintext is the concatenation of these blocks
           (it may end with the blank that encryption added as padding).
*/

#include "rsa.h"

bool validateCiphertext(std::string& text, const PrivateKey& priv, std::string& error) {
    // Check 1
    if (text.empty()) {
        error = "The ciphertext is empty.";
        return false;
    }
    // Check 2 (shared with the plaintext validation, see alphabet.cpp)
    if (!normalizeText(text, error))
        return false;
    // Check 3
    if (text.size() % L != 0) {
        error = "Its length is " + std::to_string(text.size()) + ", which is not a multiple of " +
                std::to_string(L) + " (every ciphertext block has " + std::to_string(L) + " letters).";
        return false;
    }
    // Checks 4 and 5, block by block
    for (size_t i = 0; i < text.size(); i += L) {
        std::string block = text.substr(i, L);
        std::string where = "Block " + std::to_string(i / L + 1) + " (\"" + block + "\")";
        uint64_t c = blockToNum(block);
        if (c >= priv.n) {
            error = where + " has value " + std::to_string(c) + ", which is not smaller than n = " +
                    std::to_string(priv.n) + ", so it cannot come from this key.";
            return false;
        }
        uint64_t m = modPow(c, priv.d, priv.n);
        if (m >= PLAIN_BLOCK_LIMIT) {
            error = where + " decrypts to m = " + std::to_string(m) + ", which is not smaller than 27^" +
                    std::to_string(K) + " = " + std::to_string(PLAIN_BLOCK_LIMIT) +
                    ", so it is not the encryption of " + std::to_string(K) + " letters with this key.";
            return false;
        }
    }
    return true;
}

std::string decrypt(const std::string& ciphertext, const PrivateKey& priv, std::ostream* trace) {
    std::string plaintext;
    // Step 1: take the blocks of L letters one by one.
    for (size_t i = 0; i < ciphertext.size(); i += L) {
        std::string block = ciphertext.substr(i, L);
        uint64_t c = blockToNum(block);              // Step 2: block -> number c < n
        uint64_t m = modPow(c, priv.d, priv.n);      //         m = c^d mod n
        std::string plainBlock = numToBlock(m, K);   //         m -> block of K letters
        plaintext += plainBlock;                     // Step 3: concatenate

        if (trace != nullptr)
            *trace << "  \"" << block << "\" -> c = " << c << " -> m = c^" << priv.d << " mod " << priv.n
                   << " = " << m << " -> \"" << plainBlock << "\"\n";
    }
    return plaintext;
}
