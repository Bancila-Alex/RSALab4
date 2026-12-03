/*
    Person A - key generation (lab feature ii).

    RSA key generation:
        1. Choose two distinct random primes p and q such that 27^K < p * q < 27^L.
        2. n = p * q and phi(n) = (p - 1) * (q - 1).
        3. Choose e at random in the required interval: 1 < e < phi(n) with gcd(e, phi(n)) = 1.
        4. d = e^(-1) mod phi(n), found with the extended Euclidean algorithm.
        Public key: (n, e).   Private key: d.

    How p and q are chosen (step 1):
        Let low be the smallest integer with low^2 > 27^K and high the largest integer with high^2 < 27^L
        (for K = 2, L = 3: low = 28 and high = 140). If p and q are both in [low, high], then
            p * q >= low^2  > 27^K   and   p * q <= high^2 < 27^L,
        so n always lands in the required interval. The primes in [28, 140] are 29, 31, 37, ..., 139.

    Exponents that are skipped (step 3):
        Let lambda = lcm(p - 1, q - 1). If e = 1 (mod lambda), then m^e = m (mod n) for every m,
        so the "encryption" would not change anything. Such an e still has gcd(e, phi(n)) = 1,
        so it has to be excluded separately.
        Example: p = 31, q = 43 gives lambda = lcm(30, 42) = 210, so e = 211, 421, 631, 841, 1051 are skipped.
*/

#include "rsa.h"

// Steps 2 and 4 for given p, q and e (also used to load the fixed example key).
void buildKeys(uint64_t p, uint64_t q, uint64_t e, PublicKey& pub, PrivateKey& priv) {
    uint64_t n = p * q;
    uint64_t phi = (p - 1) * (q - 1);
    uint64_t d = modInverse(e, phi);   // e * d = 1 (mod phi(n))

    pub.n = n;
    pub.e = e;
    priv.n = n;
    priv.d = d;
    priv.p = p;
    priv.q = q;
}

void generateKeys(PublicKey& pub, PrivateKey& priv) {
    // Bounds for the primes (see the comment at the top of the file).
    uint64_t low = 1;
    while (low * low <= PLAIN_BLOCK_LIMIT)
        low++;                                          // smallest low with low^2 > 27^K   (28)
    uint64_t high = low;
    while ((high + 1) * (high + 1) < CIPHER_BLOCK_LIMIT)
        high++;                                         // largest high with high^2 < 27^L  (140)

    // Step 1: two distinct random primes in [low, high].
    uint64_t p = randomPrime(low, high);
    uint64_t q;
    do {
        q = randomPrime(low, high);
    } while (q == p);

    // Step 2: phi(n), and lambda = lcm(p - 1, q - 1) = (p - 1)(q - 1) / gcd(p - 1, q - 1).
    uint64_t phi = (p - 1) * (q - 1);
    uint64_t lambda = phi / gcd(p - 1, q - 1);

    // Step 3: random e with 1 < e < phi(n) and gcd(e, phi(n)) = 1, skipping e = 1 (mod lambda).
    uint64_t e;
    do {
        e = randomInRange(2, phi - 1);
    } while (gcd(e, phi) != 1 || e % lambda == 1);

    // Steps 2 and 4: n and d.
    buildKeys(p, q, e, pub, priv);
}
