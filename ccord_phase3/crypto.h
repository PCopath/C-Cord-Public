/* crypto.h -- C-Cord cryptographic primitives (Step 4 / F11-F13).
 *
 * Built as an independent module so the same audited math is linked into
 * BOTH the server and the client:
 *     gcc -Wall -o server server.c crypto.c
 *     gcc -Wall -o client client.c crypto.c
 *
 * "Never roll your own crypto for production" (Kerckhoffs) -- this is a
 * teaching exercise to understand the mechanics of the algorithms. */

#ifndef CRYPTO_H
#define CRYPTO_H

/* Modular exponentiation: (base^exp) mod mod, by square-and-multiply so it
 * stays O(log exp) and never overflows while mod < 2^32 (each intermediate
 * product fits in 64 bits). Shared by Diffie-Hellman (F12) and Toy RSA (F13). */
unsigned long long modexp(unsigned long long base,
                          unsigned long long exp,
                          unsigned long long mod);

/* Generalized Caesar (F11): shift every byte by <key> (mod 256), in place.
 * decrypt is the inverse shift. Works on raw bytes, so it is binary-safe --
 * which is exactly why the wire must use length-prefixed framing, never a
 * '\n' delimiter (the cipher can produce a '\n' byte anywhere). */
void caesar_encrypt(unsigned char *buf, int len, unsigned char key);
void caesar_decrypt(unsigned char *buf, int len, unsigned char key);

/* Diffie-Hellman key agreement (F12) over a fixed public group (p, g). Both
 * parties pick a private secret, exchange g^secret mod p, then raise the
 * peer's value to their own secret -- landing on the same shared number
 * without ever sending it. dh_derive_key() folds that number into one
 * non-zero byte to use as the Caesar key (F11). */
unsigned long long dh_modulus(void);      /* the prime p (also for CRYPTO_CONFIG) */
unsigned long long dh_generator(void);    /* the generator g */
unsigned long long dh_public(unsigned long long secret);   /* g^secret mod p */
unsigned long long dh_shared(unsigned long long peer_public,
                             unsigned long long secret);    /* peer^secret mod p */
unsigned char      dh_derive_key(unsigned long long shared);

#endif /* CRYPTO_H */
