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

/* Build one wire frame:
 *     [ 2-byte length ][ Caesar( payload || 2-byte keyed MAC ) ]
 * The length counts the encrypted block (payload + MAC). The MAC (F13) lets the
 * receiver detect tampering. Returns the whole frame length, or -1 on overflow. */
int frame_build(unsigned char *out, int outmax,
                const unsigned char *payload, int plen, unsigned char key, int method)
{
	int total = plen + 2;                         /* payload + 2-byte MAC */
	unsigned short mac;

	if (plen < 0 || total > 0xFFFF || total + 2 > outmax)
		return -1;
	mac = mac16(payload, plen, key);

	out[0] = (unsigned char)((total >> 8) & 0xFF);
	out[1] = (unsigned char)(total & 0xFF);
	memcpy(out + 2, payload, plen);
	out[2 + plen]     = (unsigned char)(mac >> 8);
	out[2 + plen + 1] = (unsigned char)(mac & 0xFF);
	if (method == CIPHER_XOR)                     /* encrypt payload+MAC together */
		xor_crypt(out + 2, total, key);
	else
		caesar_encrypt(out + 2, total, key);
	return total + 2;
}

/* Take one whole frame from the front of buf, if present. Decrypts into out,
 * verifies the trailing MAC, and compacts buf. Returns the PAYLOAD length, or
 *   -1  the frame is not fully buffered yet (read more and retry),
 *   -2  the frame arrived but its MAC does not match (tampered / wrong key) --
 *       the frame is still consumed so the stream stays in sync. */
int frame_take(unsigned char *buf, int *buflen,
               unsigned char *out, int outmax, unsigned char key, int method)
{
	int len, total, plen;
	unsigned short got, want;

	if (*buflen < 2) return -1;                  /* length header not here yet */
	len = (buf[0] << 8) | buf[1];
	total = 2 + len;
	if (len > outmax || *buflen < total)         /* block incomplete / too big */
		return -1;

	memcpy(out, buf + 2, len);
	if (method == CIPHER_XOR)
		xor_crypt(out, len, key);
	else
		caesar_decrypt(out, len, key);
	memmove(buf, buf + total, *buflen - total);  /* consume the frame regardless */
	*buflen -= total;

	if (len < 2) return -2;                       /* too short to hold a MAC */
	plen = len - 2;
	got  = (unsigned short)((out[plen] << 8) | out[plen + 1]);
	want = mac16(out, plen, key);
	if (got != want) return -2;                   /* integrity check failed */
	out[plen] = '\0';
	return plen;
}

/* F13 second symmetric method: XOR with a keystream (key, key+1, key+2, ...).
 * XOR is self-inverse, so the same call both encrypts and decrypts. */
void xor_crypt(unsigned char *buf, int len, unsigned char key)
{
	int i;

	for (i = 0; i < len; i++)
		buf[i] ^= (unsigned char)(key + i);
}

/* F13 asymmetric method: the brief's Toy RSA keypair, applied per character. */
#define RSA_E 17ULL
#define RSA_D 2753ULL
#define RSA_N 3233ULL

unsigned long long rsa_e(void) { return RSA_E; }
unsigned long long rsa_d(void) { return RSA_D; }
unsigned long long rsa_n(void) { return RSA_N; }

unsigned long long rsa_encrypt_char(unsigned char m)
{
	return modexp((unsigned long long)m, RSA_E, RSA_N);   /* m^e mod n */
}

unsigned long long rsa_decrypt_char(unsigned long long c)
{
	return modexp(c, RSA_D, RSA_N);                       /* c^d mod n */
}

/* F13 integrity: FNV-1a over the bytes, with the session key folded in first
 * so the digest also proves authenticity (only a holder of the key can make a
 * matching MAC). Returns the low 16 bits, avalanche-mixed. */
unsigned short mac16(const unsigned char *buf, int len, unsigned char key)
{
	unsigned int h = 2166136261u;   /* FNV-1a offset basis */
	int i;

	h ^= key;                        /* key the MAC */
	h *= 16777619u;                  /* FNV prime  */
	for (i = 0; i < len; i++) {
		h ^= buf[i];
		h *= 16777619u;
	}
	return (unsigned short)((h ^ (h >> 16)) & 0xFFFF);
}
