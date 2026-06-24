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

/* Active symmetric cipher selector (F13/F14) -- chosen per session. */
#define CIPHER_CAESAR 0
#define CIPHER_XOR    1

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

/* ---- Wire framing (F11) ----
 * Each message on the socket is  [ 2-byte big-endian length ][ length bytes ].
 * Length-prefixed, NOT '\n'-delimited, because the cipher is binary and can
 * emit a '\n' byte anywhere; a delimiter would desynchronise the stream. */

/* SEND side: Caesar-encrypt <payload> (plen bytes) with <key> and prepend the
 * 2-byte length into <out> (capacity outmax). Returns the total frame length
 * (plen + 2), or -1 if it would overflow <out> or plen > 65535. */
int frame_build(unsigned char *out, int outmax,
                const unsigned char *payload, int plen, unsigned char key, int method);

/* RECEIVE side: if <buf> (*buflen valid bytes) holds at least one whole frame,
 * Caesar-decrypt its payload into <out> (capacity outmax), drop that frame
 * from the front of <buf> (updating *buflen), and return the payload length.
 * If no complete frame is buffered yet, return -1 and leave <buf> untouched. */
int frame_take(unsigned char *buf, int *buflen,
               unsigned char *out, int outmax, unsigned char key, int method);

/* ---- F13: second symmetric cipher, asymmetric cipher, integrity ---- */

/* Second symmetric method -- XOR keystream (a tiny Vigenere). The DH key byte
 * seeds a keystream (key, key+1, key+2, ...) XOR-ed with the data. XOR is its
 * own inverse, so the one function both encrypts and decrypts. */
void xor_crypt(unsigned char *buf, int len, unsigned char key);

/* Asymmetric method -- Toy RSA (brief §6), one character at a time:
 * encrypt c = m^e mod n  (public key);  decrypt m = c^d mod n  (private key). */
unsigned long long rsa_encrypt_char(unsigned char m);
unsigned long long rsa_decrypt_char(unsigned long long c);
unsigned long long rsa_e(void);   /* public exponent  17   */
unsigned long long rsa_d(void);   /* private exponent 2753 */
unsigned long long rsa_n(void);   /* modulus          3233 */

/* Integrity -- a 16-bit keyed MAC (FNV-1a folded with the session key). The
 * sender appends it inside the frame; the receiver recomputes and rejects the
 * message when it differs (tamper detection = Integrity + Authenticity). */
unsigned short mac16(const unsigned char *buf, int len, unsigned char key);

#endif /* CRYPTO_H */
