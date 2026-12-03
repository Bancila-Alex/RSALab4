/*
    Automatic tests for the RSA lab.

    The expected values were computed independently in Python. Run the Tests project:
    it prints every failed check and a summary, and exits with code 1 if anything failed.
*/

#include <iostream>
#include <random>
#include <set>
#include <string>
#include "../Lab4/rsa.h"

static int checks = 0;
static int failures = 0;

// Records one check; prints the line and the expression when it fails.
static void check(bool ok, const char* expression, int line) {
    checks++;
    if (!ok) {
        failures++;
        std::cout << "FAILED (tests.cpp line " << line << "): " << expression << '\n';
    }
}

// Records one equality check; prints both values when it fails.
template <class A, class B>
static void checkEqual(const A& actual, const B& expected, const char* expression, int line) {
    checks++;
    if (!(actual == expected)) {
        failures++;
        std::cout << "FAILED (tests.cpp line " << line << "): " << expression << "\n    got      \"" << actual
                  << "\"\n    expected \"" << expected << "\"\n";
    }
}

#define CHECK(condition) check((condition), #condition, __LINE__)
#define CHECK_EQ(actual, expected) checkEqual((actual), (expected), #actual " == " #expected, __LINE__)

// Runs the plaintext validation on a copy and returns whether it passed.
static bool plaintextOk(std::string text) {
    std::string error;
    return validatePlaintext(text, error);
}

// Runs the ciphertext validation on a copy and returns whether it passed.
static bool ciphertextOk(std::string text, const PrivateKey& priv) {
    std::string error;
    return validateCiphertext(text, priv, error);
}

static void testAlphabet() {
    CHECK_EQ(charToNum(' '), 0);
    CHECK_EQ(charToNum('A'), 1);
    CHECK_EQ(charToNum('Z'), 26);
    CHECK_EQ(charToNum('a'), -1);
    CHECK_EQ(charToNum('2'), -1);
    CHECK_EQ(numToChar(0), ' ');
    CHECK_EQ(numToChar(26), 'Z');
    for (int x = 0; x < ALPHABET_SIZE; x++)
        CHECK_EQ(charToNum(numToChar(x)), x);

    CHECK_EQ(PLAIN_BLOCK_LIMIT, 729u);
    CHECK_EQ(CIPHER_BLOCK_LIMIT, 19683u);

    CHECK_EQ(blockToNum("HI"), 225u);
    CHECK_EQ(blockToNum("  "), 0u);
    CHECK_EQ(blockToNum("ZZ"), 728u);
    CHECK_EQ(blockToNum("ZZZ"), 19682u);
    CHECK_EQ(numToBlock(225, 2), std::string("HI"));
    CHECK_EQ(numToBlock(101, 3), std::string(" CT"));
    CHECK_EQ(numToBlock(0, 3), std::string("   "));
    for (uint64_t x = 0; x < CIPHER_BLOCK_LIMIT; x++)   // every 3-letter block, both directions
        if (blockToNum(numToBlock(x, 3)) != x) {
            CHECK(false && "numToBlock / blockToNum round trip");
            break;
        }

    std::string text = "hello World", error;
    CHECK(normalizeText(text, error));
    CHECK_EQ(text, std::string("HELLO WORLD"));
    text = "ab3";
    CHECK(!normalizeText(text, error));
}

static void testMath() {
    CHECK_EQ(modPow(3, 5, 7), 5u);
    CHECK_EQ(modPow(225, 11, 1333), 101u);
    CHECK_EQ(modPow(5, 0, 7), 1u);
    CHECK_EQ(modPow(0, 5, 7), 0u);
    CHECK_EQ(gcd(1260, 11), 1u);
    CHECK_EQ(gcd(30, 42), 6u);
    CHECK_EQ(gcd(7, 0), 7u);
    CHECK_EQ(modInverse(11, 1260), 1031u);
    CHECK_EQ(modInverse(5, 18768), 11261u);
    CHECK_EQ(modInverse(6, 9), 0u);   // gcd(6, 9) = 3: no inverse

    CHECK(!isPrime(0));
    CHECK(!isPrime(1));
    CHECK(isPrime(2));
    CHECK(isPrime(3));
    CHECK(!isPrime(4));
    CHECK(isPrime(139));
    CHECK(!isPrime(141));
    int primes = 0;
    for (uint64_t x = 28; x <= 140; x++)
        primes += isPrime(x);
    CHECK_EQ(primes, 25);   // 29, 31, ..., 139

    for (int i = 0; i < 1000; i++) {
        uint64_t x = randomInRange(10, 20);
        CHECK(x >= 10 && x <= 20);
        uint64_t p = randomPrime(28, 140);
        CHECK(isPrime(p) && p >= 28 && p <= 140);
    }
}

static void testExampleKey() {
    PublicKey pub;
    PrivateKey priv;
    buildKeys(31, 43, 11, pub, priv);
    CHECK_EQ(pub.n, 1333u);
    CHECK_EQ(pub.e, 11u);
    CHECK_EQ(priv.n, 1333u);
    CHECK_EQ(priv.d, 1031u);

    CHECK_EQ(encrypt("HI", pub), std::string(" CT"));
    CHECK_EQ(encrypt("HELLO WORLD", pub), std::string("AC AR AIV VKAS ASM"));
    CHECK_EQ(encrypt("RSA", pub), std::string("AERAVF"));
    CHECK_EQ(decrypt("AC AR AIV VKAS ASM", priv), std::string("HELLO WORLD "));
    CHECK_EQ(decrypt(" CT", priv), std::string("HI"));

    // Plaintext validation
    CHECK(!plaintextOk(""));
    CHECK(!plaintextOk("HELLO2"));
    CHECK(!plaintextOk("HELLO, WORLD"));
    CHECK(plaintextOk("HELLO WORLD"));
    CHECK(plaintextOk("   "));
    std::string lower = "hello", error;
    CHECK(validatePlaintext(lower, error));
    CHECK_EQ(lower, std::string("HELLO"));

    // Ciphertext validation
    CHECK(!ciphertextOk("", priv));
    CHECK(!ciphertextOk("ABCD", priv));    // length not a multiple of 3
    CHECK(!ciphertextOk("AB1", priv));     // symbol outside the alphabet
    CHECK(!ciphertextOk("ZZZ", priv));     // 19682 >= n = 1333
    CHECK(!ciphertextOk("  D", priv));     // c = 4 < n, but it decrypts to m = 1306 >= 729
    CHECK(ciphertextOk("AC AR AIV VKAS ASM", priv));
    std::string lowerCipher = "ac ar aiv vkas asm";
    CHECK(validateCiphertext(lowerCipher, priv, error));
    CHECK_EQ(lowerCipher, std::string("AC AR AIV VKAS ASM"));

    // Every 2-letter block encrypts to a valid ciphertext and decrypts back to itself.
    for (uint64_t m = 0; m < PLAIN_BLOCK_LIMIT; m++) {
        std::string block = numToBlock(m, K);
        std::string cipher = encrypt(block, pub);
        if (!ciphertextOk(cipher, priv) || decrypt(cipher, priv) != block) {
            CHECK(false && "every block round trip with the example key");
            break;
        }
    }
    // Exactly 729 of the 3-letter blocks pass validation: the encryptions of the 729 plaintext blocks.
    int valid = 0;
    for (uint64_t c = 0; c < CIPHER_BLOCK_LIMIT; c++)
        valid += ciphertextOk(numToBlock(c, L), priv);
    CHECK_EQ(valid, 729);
}

static void testSecondKey() {
    PublicKey pub;
    PrivateKey priv;
    buildKeys(137, 139, 5, pub, priv);
    CHECK_EQ(pub.n, 19043u);
    CHECK_EQ(priv.d, 11261u);
    CHECK_EQ(encrypt("ATTACK AT DAWN", pub), std::string("MYFEWYSAK  AFXVMHQIFD"));
    CHECK_EQ(decrypt("MYFEWYSAK  AFXVMHQIFD", priv), std::string("ATTACK AT DAWN"));
}

static void testRandomKeys() {
    std::mt19937 textGenerator(12345);   // fixed seed: the random plaintexts are the same on every run
    std::set<uint64_t> primesSeen;
    for (int run = 0; run < 2000; run++) {
        PublicKey pub;
        PrivateKey priv;
        generateKeys(pub, priv);
        uint64_t p = priv.p, q = priv.q;
        uint64_t phi = (p - 1) * (q - 1);
        uint64_t lambda = phi / gcd(p - 1, q - 1);
        primesSeen.insert(p);

        bool keyOk = isPrime(p) && isPrime(q) && p != q && pub.n == p * q && priv.n == pub.n &&
                     pub.n > PLAIN_BLOCK_LIMIT && pub.n < CIPHER_BLOCK_LIMIT &&
                     pub.e > 1 && pub.e < phi && gcd(pub.e, phi) == 1 &&
                     pub.e * priv.d % phi == 1 && pub.e % lambda != 1;
        if (!keyOk) {
            std::cout << "    bad key: p = " << p << ", q = " << q << ", e = " << pub.e << ", d = " << priv.d << '\n';
            CHECK(false && "random key satisfies every condition");
            break;
        }

        // A random plaintext of 1 to 30 symbols survives encryption and decryption.
        std::uniform_int_distribution<int> lengthDist(1, 30), symbolDist(0, ALPHABET_SIZE - 1);
        std::string plaintext;
        int length = lengthDist(textGenerator);
        for (int i = 0; i < length; i++)
            plaintext += numToChar(symbolDist(textGenerator));
        std::string padded = plaintext;
        while (padded.size() % K != 0)
            padded += ' ';

        std::string cipher = encrypt(plaintext, pub);
        if (cipher.size() != padded.size() / K * L || !ciphertextOk(cipher, priv) || decrypt(cipher, priv) != padded) {
            std::cout << "    round trip failed: \"" << plaintext << "\" with n = " << pub.n << ", e = " << pub.e << '\n';
            CHECK(false && "random round trip");
            break;
        }
    }
    CHECK(primesSeen.size() > 20);   // the keys really are random: most of the 25 primes appear
}

int main() {
    testAlphabet();
    testMath();
    testExampleKey();
    testSecondKey();
    testRandomKeys();

    std::cout << checks - failures << " of " << checks << " checks passed.\n";
    return failures == 0 ? 0 : 1;
}
