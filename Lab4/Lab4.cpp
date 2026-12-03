/*
    Lab 4 - RSA public key cryptosystem.
    Person B - the menu (main program).

    Features required by the lab:
        (i)   Setting: the alphabet has 27 symbols, the blank and the letters A-Z.     -> alphabet.cpp
        (ii)  Generates a public key and a private key (the public key is random).    -> keys.cpp
        (iii) Encrypts a plaintext with the public key, with plaintext validation.    -> encrypt.cpp
        (iv)  Decrypts a ciphertext with the private key, with ciphertext validation. -> decrypt.cpp
*/

#include <iostream>
#include <string>
#include "rsa.h"

// The keys currently in use. hasKeys stays false until a key pair has been generated or loaded.
static PublicKey publicKey;
static PrivateKey privateKey;
static bool hasKeys = false;

// Reads a whole line (blanks included). Returns false when the input has ended.
static bool readLine(std::string& line) {
    if (!std::getline(std::cin, line))
        return false;
    if (!line.empty() && line.back() == '\r')   // input redirected from a Windows text file
        line.pop_back();
    return true;
}

// Feature (i): shows the alphabet and the block sizes.
static void printSetting() {
    std::cout << "Alphabet (" << ALPHABET_SIZE << " symbols):";
    for (int x = 0; x < ALPHABET_SIZE; x++) {
        char c = numToChar(x);
        if (c == ' ')
            std::cout << " blank=" << x;
        else
            std::cout << ' ' << c << '=' << x;
    }
    std::cout << "\nPlaintext blocks have " << K << " letters, ciphertext blocks have " << L << " letters, so "
              << PLAIN_BLOCK_LIMIT << " < n < " << CIPHER_BLOCK_LIMIT << ".\n";
}

static void printKeys() {
    uint64_t phi = (privateKey.p - 1) * (privateKey.q - 1);
    std::cout << "Public key:  n = " << publicKey.n << ", e = " << publicKey.e << '\n';
    std::cout << "Private key: d = " << privateKey.d << '\n';
    std::cout << "  (secret: p = " << privateKey.p << ", q = " << privateKey.q << ", phi(n) = " << phi << ")\n";
    std::cout << "  check: " << PLAIN_BLOCK_LIMIT << " < n < " << CIPHER_BLOCK_LIMIT
              << ", gcd(e, phi(n)) = " << gcd(publicKey.e, phi)
              << ", e * d mod phi(n) = " << (publicKey.e * privateKey.d) % phi << '\n';
}

static void generateMenu() {
    generateKeys(publicKey, privateKey);
    hasKeys = true;
    std::cout << "New random key pair generated.\n";
    printKeys();
}

static void loadExampleMenu() {
    buildKeys(31, 43, 11, publicKey, privateKey);   // the example key from the README
    hasKeys = true;
    std::cout << "Example key loaded.\n";
    printKeys();
}

static void encryptMenu() {
    std::cout << "Plaintext (blanks and letters A-Z): ";
    std::string text, error;
    if (!readLine(text))
        return;
    if (!validatePlaintext(text, error)) {
        std::cout << "Invalid plaintext. " << error << '\n';
        return;
    }
    std::cout << "Encrypting with the public key (n = " << publicKey.n << ", e = " << publicKey.e << "):\n";
    std::string ciphertext = encrypt(text, publicKey, &std::cout);
    std::cout << "Ciphertext: \"" << ciphertext << "\"  (between the quotes; blanks are part of it)\n";
}

static void decryptMenu() {
    std::cout << "Ciphertext (blanks and letters A-Z, length a multiple of " << L << "): ";
    std::string text, error;
    if (!readLine(text))
        return;
    if (!validateCiphertext(text, privateKey, error)) {
        std::cout << "Invalid ciphertext. " << error << '\n';
        return;
    }
    std::cout << "Decrypting with the private key (n = " << privateKey.n << ", d = " << privateKey.d << "):\n";
    std::string plaintext = decrypt(text, privateKey, &std::cout);
    std::cout << "Plaintext: \"" << plaintext << "\"\n";
}

int main() {
    std::cout << "RSA cryptosystem (Lab 4)\n";
    printSetting();

    while (true) {
        std::cout << "\n1. Generate a new random key pair\n"
                  << "2. Show the current keys\n"
                  << "3. Encrypt a plaintext (public key)\n"
                  << "4. Decrypt a ciphertext (private key)\n"
                  << "5. Load the example key (p = 31, q = 43, e = 11)\n"
                  << "6. Show the alphabet\n"
                  << "0. Exit\n"
                  << "Choice: ";
        std::string choice;
        if (!readLine(choice) || choice == "0")
            break;

        if (choice == "1")
            generateMenu();
        else if (choice == "5")
            loadExampleMenu();
        else if (choice == "6")
            printSetting();
        else if (choice == "2" || choice == "3" || choice == "4") {
            if (!hasKeys) {   // encryption and decryption need a key pair first
                std::cout << "There are no keys yet. Choose 1 to generate a key pair or 5 to load the example key.\n";
                continue;
            }
            if (choice == "2")
                printKeys();
            else if (choice == "3")
                encryptMenu();
            else
                decryptMenu();
        }
        else
            std::cout << "Unknown choice. Type a number from 0 to 6.\n";
    }
    return 0;
}
