/* crypto.c -- C-Cord cryptographic primitives (Step 4). See crypto.h. */

#include <string.h>      /* memmove for frame_take */
#include "crypto.h"

/* Square-and-multiply modular exponentiation. Walk the exponent bit by bit:
 * square the running base every step, and fold it into the result whenever
 * the current exponent bit is 1. O(log exp) multiplications, and because the
 * project keeps every modulus below 2^32, each (a*b) product fits in 64 bits
 * so there is no overflow -- the problem the brief warns about. */
unsigned long long modexp(unsigned long long base,
                          unsigned long long exp,
                          unsigned long long mod)
{
	unsigned long long result = 1;

	if (mod == 1) return 0;        /* everything is 0 mod 1 */
	base %= mod;
	while (exp > 0) {
		if (exp & 1ULL)                        /* low bit set: fold base in */
			result = (result * base) % mod;
		exp >>= 1;
		base = (base * base) % mod;            /* square for the next bit */
	}
	return result;
}

/* Generalized Caesar: add the key to every byte. unsigned char arithmetic
 * wraps at 256 for free, so this is exact mod-256 and binary-safe. */
void caesar_encrypt(unsigned char *buf, int len, unsigned char key)
{
	int i;

	for (i = 0; i < len; i++)
		buf[i] = (unsigned char)(buf[i] + key);
}

/* Inverse shift: subtract the same key (mod 256). */
void caesar_decrypt(unsigned char *buf, int len, unsigned char key)
{
	int i;

	for (i = 0; i < len; i++)
		buf[i] = (unsigned char)(buf[i] - key);
}

/* A small fixed Diffie-Hellman group. p is a 31-bit prime, so every value
 * stays below 2^31 and modexp's intermediate (a*b) products fit in 64 bits --
 * the overflow the brief warns about. A teaching group; real DH uses 2048-bit+
 * primes. */
#define DH_P 2147483647ULL   /* 2^31 - 1, a Mersenne prime */
#define DH_G 16807ULL        /* generator within this group */

unsigned long long dh_modulus(void)   { return DH_P; }
unsigned long long dh_generator(void) { return DH_G; }

unsigned long long dh_public(unsigned long long secret)
{
	return modexp(DH_G, secret, DH_P);                 /* g^secret mod p */
}

unsigned long long dh_shared(unsigned long long peer_public, unsigned long long secret)
{
	return modexp(peer_public, secret, DH_P);          /* peer^secret mod p */
}

/* Fold the shared number's bytes into one and force it non-zero (a zero
 * Caesar shift would leave the text in clear). Deterministic, so both ends
 * derive the identical key from the identical shared secret. */
unsigned char dh_derive_key(unsigned long long shared)
{
	unsigned char k = (unsigned char)(shared ^ (shared >> 8) ^ (shared >> 16) ^
	                                  (shared >> 24) ^ (shared >> 32));
	return k ? k : 0x2A;                               /* never 0 */
}

/* Build one wire frame: [hi][lo][ Caesar(payload) ]. Length is big-endian
 * (network order). */
int frame_build(unsigned char *out, int outmax,
                const unsigned char *payload, int plen, unsigned char key)
{
	int i;

	if (plen < 0 || plen > 0xFFFF || plen + 2 > outmax)
		return -1;
	out[0] = (unsigned char)((plen >> 8) & 0xFF);
	out[1] = (unsigned char)(plen & 0xFF);
	for (i = 0; i < plen; i++)
		out[2 + i] = (unsigned char)(payload[i] + key);   /* encrypt in place */
	return plen + 2;
}

/* Take one whole frame from the front of buf, if present. Returns the payload
 * length (decrypted into out) and compacts buf; returns -1 when the frame is
 * not fully buffered yet (caller should read more bytes and retry). */
int frame_take(unsigned char *buf, int *buflen,
               unsigned char *out, int outmax, unsigned char key)
{
	int len, i, total;

	if (*buflen < 2) return -1;                  /* length header not here yet */
	len = (buf[0] << 8) | buf[1];
	total = 2 + len;
	if (len > outmax || *buflen < total)         /* payload incomplete / too big */
		return -1;
	for (i = 0; i < len; i++)
		out[i] = (unsigned char)(buf[2 + i] - key);       /* decrypt */
	memmove(buf, buf + total, *buflen - total);  /* drop the consumed frame */
	*buflen -= total;
	return len;
}
