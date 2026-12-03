# RSA (Cryptography, Lab 4)

A C++ console program that implements the **RSA public key cryptosystem** over a 27-symbol alphabet (the blank and the letters A–Z). It generates a random key pair, encrypts a plaintext with the public key and decrypts a ciphertext with the private key. Both texts are validated first.

Written by a team of two. Person A owns key generation and decryption. Person B owns the alphabet, encryption and the menu.

## Lab features

| Lab requirement | Where | Menu option |
|---|---|---|
| (i) Setting: 27 symbols, blank = 0, A = 1, …, Z = 26 | `Lab4/rsa.h`, `Lab4/alphabet.cpp` | 6 (also shown at start-up) |
| (ii) Generate a public and a private key; the public key is random | `Lab4/keys.cpp`, `Lab4/rsa_math.cpp` | 1 |
| (iii) Encrypt a plaintext with the public key, with plaintext validation | `Lab4/encrypt.cpp` | 3 |
| (iv) Decrypt a ciphertext with the private key, with ciphertext validation | `Lab4/decrypt.cpp` | 4 |

Option 5 loads a fixed example key (p = 31, q = 43, e = 11), so results can be checked by hand. Option 2 shows the current keys.

## How it works

### Alphabet and blocks

- Every symbol has a value: blank = 0, A = 1, …, Z = 26.
- A block of letters is read as a number in base 27, so `"HI"` = 8 · 27 + 9 = 225.
- The plaintext is cut into blocks of **k = 2** letters, and the ciphertext is written in blocks of **l = 3** letters.
- The modulus must satisfy **27^k < n < 27^l**, so **729 < n < 19683**. Then:
  - every plaintext block m < 729 is smaller than n, so it survives "mod n";
  - every ciphertext number c < n is smaller than 19683, so it always fits in 3 letters.

### Key generation (`keys.cpp`)

1. Pick two distinct random primes p and q in [28, 140].
   - 28 is the smallest integer whose square is above 729, and 140 is the largest whose square is below 19683.
   - So n = p · q always lands in (729, 19683). The possible primes are 29, 31, …, 139.
2. n = p · q and φ(n) = (p − 1)(q − 1).
3. Pick a random e with 1 < e < φ(n) and gcd(e, φ(n)) = 1. This is the random public key "in the required interval".
   - The program also skips any e with e ≡ 1 (mod lcm(p − 1, q − 1)). For such an e, m^e ≡ m (mod n) for every m, so encryption would change nothing.
4. d = e⁻¹ mod φ(n), computed with the extended Euclidean algorithm.

The public key is **(n, e)** and the private key is **d**.

### Encryption (`encrypt.cpp`)

**Plaintext validation:**
- the plaintext must not be empty;
- lowercase letters are accepted and turned into uppercase;
- any other symbol outside the alphabet is rejected, with its position in the error message.

**Encryption:**
1. Pad with blanks to an even length.
2. For every 2-letter block, compute m, then c = m^e mod n, and write c as 3 letters.

### Decryption (`decrypt.cpp`)

**Ciphertext validation** rejects a ciphertext that:
- is empty;
- contains a symbol outside the alphabet;
- has a length that is not a multiple of 3;
- has a block c ≥ n, because encryption never produces one;
- has a block that decrypts to m ≥ 729, because that block is not the encryption of 2 letters under this key.

**Decryption:** for every 3-letter block, compute c, then m = c^d mod n, and write m as 2 letters. A blank added as padding stays at the end of the decrypted text.

### Number theory (`rsa_math.cpp`)

- Square-and-multiply for m^e mod n.
- Euclid's algorithm for the gcd, and the extended version for the inverse.
- Trial division for primality.
- `std::mt19937_64`, seeded from `std::random_device`, for randomness.

All numbers stay below 19683, so every product fits in `uint64_t` without overflow.

## Worked example

Example key: p = 31, q = 43, n = 1333, φ(n) = 1260, e = 11, d = 1031.

| Block | m | c = m^11 mod 1333 | Cipher block |
|---|---|---|---|
| `HE` | 221 | 810 | `AC␣` |
| `LL` | 336 | 1215 | `AR␣` |
| `O␣` | 405 | 994 | `AIV` |
| `WO` | 636 | 605 | `␣VK` |
| `RL` | 498 | 1242 | `AS␣` |
| `D␣` | 108 | 1255 | `ASM` |

`HELLO WORLD` encrypts to `AC AR AIV VKAS ASM`, and decrypting that gives back `HELLO WORLD ` (␣ marks a blank). A blank is a real symbol, so copy ciphertexts exactly.

Invalid inputs with this key:

| Input | Result |
|---|---|
| plaintext `HELLO2` | rejected: position 6 holds '2' |
| ciphertext `ABCD` | rejected: the length 4 is not a multiple of 3 |
| ciphertext `ZZZ` | rejected: 19682 is not below n = 1333 |
| ciphertext `␣␣D` | rejected: it decrypts to m = 1306, which is not below 729 |

## Build and run

You need Visual Studio 2026 with the "Desktop development with C++" workload (toolset v145, C++20).

1. Open `RSALab4.slnx`.
2. Make sure **Lab4** is the startup project. If it isn't, right-click it and choose *Set as Startup Project*.
3. Press **Ctrl+F5** to run the menu.

To run the tests, set **Tests** as the startup project and press Ctrl+F5. It prints every failed check and a final count, for example `2094 of 2094 checks passed.`

From a Developer PowerShell, in the repository folder:

```powershell
msbuild RSALab4.slnx -p:Configuration=Debug -p:Platform=x64
.\x64\Debug\Tests.exe
.\x64\Debug\Lab4.exe
```

## What the tests check (`Tests/tests.cpp`)

The expected values were computed independently in Python.

- **Alphabet:** symbol values, and block ↔ number conversion for every 3-letter block.
- **Math:** `modPow`, `gcd`, `modInverse` and `isPrime` on known values, and random numbers staying in range.
- **Example key:** the worked example above, every validation case, all 729 two-letter blocks round-tripping, and exactly 729 of the 19683 three-letter blocks passing ciphertext validation.
- **Second key:** p = 137, q = 139, e = 5 turns `ATTACK AT DAWN` into `MYFEWYSAK  AFXVMHQIFD`.
- **2000 random key pairs:** every key condition from the section above, plus a random plaintext surviving encryption and decryption.

## Project layout

```
RSALab4.slnx           solution (Lab4 + Tests)
Lab4/
  rsa.h                shared header: setting, key structs, every declaration     (A + B)
  alphabet.cpp         symbols <-> numbers, blocks <-> numbers, text normalisation  (B)
  encrypt.cpp          plaintext validation, encryption                            (B)
  Lab4.cpp             menu                                                         (B)
  rsa_math.cpp         modPow, gcd, modInverse, isPrime, random numbers and primes  (A)
  keys.cpp             key generation                                               (A)
  decrypt.cpp          ciphertext validation, decryption                            (A)
Tests/
  tests.cpp            automatic tests
```

## Choices to confirm with the lab teacher

- Block sizes k = 2 and l = 3.
- "The public key will be randomly generated in the required interval" is read as: e is random with 1 < e < φ(n) and gcd(e, φ(n)) = 1. p and q are random as well.
- Lowercase input is accepted as uppercase instead of being rejected.
- The blank added as padding is kept at the end of the decrypted text.
