/*
    Person B - encryption with the public key (lab feature iii).

    Plaintext validation:
        - the plaintext must not be empty;
        - lowercase letters are turned into uppercase ones;
        - every other symbol must be a blank or a letter A-Z.

    RSA encryption with the public key (n, e):
        1. If needed, pad the plaintext with blanks so that its length is a multiple of K.
        2. Cut it into blocks of K letters.
        3. For every block: m = blockToNum(block) (so 0 <= m < 27^K < n),
                            c = m^e mod n          (so 0 <= c < n < 27^L),
                            write c as a block of L letters.
        4. The ciphertext is the concatenation of these L-letter blocks.
*/

#include "rsa.h"

bool validatePlaintext(std::string& text, std::string& error) {
    if (text.empty()) {
        error = "The plaintext is empty.";
        return false;
    }
    // Uppercase the letters and reject any symbol outside the alphabet (see alphabet.cpp).
    return normalizeText(text, error);
}

std::string encrypt(const std::string& plaintext, const PublicKey& pub, std::ostream* trace) {
    // Step 1: pad with blanks up to a multiple of K letters.
    std::string padded = plaintext;
    while (padded.size() % K != 0)
        padded += ' ';

    std::string ciphertext;
    // Step 2: take the blocks of K letters one by one.
    for (size_t i = 0; i < padded.size(); i += K) {
        std::string block = padded.substr(i, K);
        uint64_t m = blockToNum(block);              // Step 3: block -> number m < 27^K
        uint64_t c = modPow(m, pub.e, pub.n);        //         c = m^e mod n
        std::string cipherBlock = numToBlock(c, L);  //         c -> block of L letters
        ciphertext += cipherBlock;                   // Step 4: concatenate

        if (trace != nullptr)
            *trace << "  \"" << block << "\" -> m = " << m << " -> c = m^" << pub.e << " mod " << pub.n
                   << " = " << c << " -> \"" << cipherBlock << "\"\n";
    }
    return ciphertext;
}
