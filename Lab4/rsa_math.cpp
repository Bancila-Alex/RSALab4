/*
    Person A - the number theory used by RSA.

    Size of the numbers: every modulus in this program is n < 27^L = 19683, so a product of two
    numbers smaller than n is below 19683^2 < 2^32 and fits easily in uint64_t (no overflow).
*/

#include <random>
#include "rsa.h"

// Random number generator, seeded once from the operating system's random source.
static std::mt19937_64 generator(std::random_device{}());

/*
    Fast modular exponentiation (square-and-multiply).
    Write the exponent in binary: exponent = sum of 2^i over its 1-bits, so
        base^exponent = product of base^(2^i) over the 1-bits.
    The powers base^1, base^2, base^4, ... are obtained by squaring, so only about
    log2(exponent) multiplications are needed instead of exponent - 1.

    Example: 3^5 mod 7, 5 = 101 in binary
        bit 1: result = 3,          base = 3^2 = 9 = 2 (mod 7)
        bit 0: result unchanged,    base = 2^2 = 4      (mod 7)
        bit 1: result = 3 * 4 = 12 = 5 (mod 7)          -> 3^5 = 243 = 5 (mod 7)
*/
uint64_t modPow(uint64_t base, uint64_t exponent, uint64_t mod) {
    uint64_t result = 1 % mod;   // "% mod" so that the answer is 0 when mod = 1
    base %= mod;
    while (exponent > 0) {
        if (exponent & 1)                      // the current bit of the exponent is 1:
            result = result * base % mod;      //   multiply this power of base into the result
        base = base * base % mod;              // base^(2^i) -> base^(2^(i+1))
        exponent >>= 1;                        // move to the next bit
    }
    return result;
}

// Euclid's algorithm: gcd(a, b) = gcd(b, a mod b), and gcd(a, 0) = a.
uint64_t gcd(uint64_t a, uint64_t b) {
    while (b != 0) {
        uint64_t r = a % b;
        a = b;
        b = r;
    }
    return a;
}

/*
    Modular inverse with the extended Euclidean algorithm.
    We keep two rows (r, s) with the invariant  r = s * a (mod m):
        start:  (oldR, oldS) = (m, 0)   because m = 0 * a (mod m)
                (r,    s   ) = (a, 1)   because a = 1 * a (mod m)
        step:   q = oldR / r, and every column is updated as (old, new) -> (new, old - q * new).
    The r column is exactly Euclid's algorithm, so at the end oldR = gcd(a, m) and
    oldS * a = gcd(a, m) (mod m). If the gcd is 1, oldS is the inverse of a.

    Example: a = 11, m = 1260
        oldR  r     oldS  s       q
        1260  11    0     1       114
        11    6     1     -114    1
        6     5     -114  115     1
        5     1     115   -229    5
        1     0     -229  1260
        gcd = 1, inverse = -229 mod 1260 = 1031   (check: 11 * 1031 = 11341 = 9 * 1260 + 1)
*/
uint64_t modInverse(uint64_t a, uint64_t m) {
    int64_t oldR = static_cast<int64_t>(m), r = static_cast<int64_t>(a % m);
    int64_t oldS = 0, s = 1;   // signed: the coefficients can become negative
    while (r != 0) {
        int64_t q = oldR / r;
        int64_t nextR = oldR - q * r;
        oldR = r;
        r = nextR;
        int64_t nextS = oldS - q * s;
        oldS = s;
        s = nextS;
    }
    if (oldR != 1)
        return 0;                                  // gcd(a, m) != 1, so a has no inverse modulo m
    int64_t inverse = oldS % static_cast<int64_t>(m);
    if (inverse < 0)
        inverse += static_cast<int64_t>(m);        // bring the result into [0, m)
    return static_cast<uint64_t>(inverse);
}

// Trial division: a composite x has a divisor d with 2 <= d and d * d <= x.
// Enough here, because the primes we need are below 150.
bool isPrime(uint64_t x) {
    if (x < 2)
        return false;
    for (uint64_t d = 2; d * d <= x; d++)
        if (x % d == 0)
            return false;
    return true;
}

// Uniformly distributed random integer in [low, high].
uint64_t randomInRange(uint64_t low, uint64_t high) {
    std::uniform_int_distribution<uint64_t> distribution(low, high);
    return distribution(generator);
}

// Draws random numbers in [low, high] until one of them is prime.
// The caller must make sure that the interval contains at least one prime.
uint64_t randomPrime(uint64_t low, uint64_t high) {
    uint64_t x;
    do {
        x = randomInRange(low, high);
    } while (!isPrime(x));
    return x;
}
