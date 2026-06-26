/* Unit test for the crypto module (pure functions, exact known vectors).
 *   gcc -Wall -o crypto_test crypto_test.c ../crypto.c && ./crypto_test
 */
#include <stdio.h>
#include <string.h>
#include "../crypto.h"

static int fails = 0;

static void check_ull(const char *name, unsigned long long got, unsigned long long want)
{
	if (got == want) {
		printf("  [OK] %s = %llu\n", name, got);
	} else {
		printf("  [XX] %s = %llu (want %llu)\n", name, got, want);
		fails++;
	}
}

int main(void)
{
	unsigned char msg[]  = {'H', 'i', 0x00, 0xFF, '!', 0x80};
	unsigned char orig[sizeof(msg)];
	unsigned char ab[]   = {'A', 'B', 'C'};

	/* Toy RSA vector (e=17, d=2753, n=3233). NOTE: the brief §6 claims
	 * 72^17 mod 3233 = 2008, but that is a TYPO in the brief -- the real
	 * ciphertext is 3000 (confirmed with Python pow() and the independent
	 * vectors below). The keys are valid: every printable ASCII round-trips. */
	check_ull("modexp(72,17,3233)",     modexp(72, 17, 3233),     3000); /* encrypt 'H' */
	check_ull("modexp(3000,2753,3233)", modexp(3000, 2753, 3233),   72); /* decrypt -> 72 */
	/* extra independent vectors */
	check_ull("modexp(4,13,497)",      modexp(4, 13, 497),       445);
	check_ull("modexp(2,10,1000)",     modexp(2, 10, 1000),       24);  /* 1024%1000 */
	check_ull("modexp(x,0,7)=1",       modexp(123456, 0, 7),       1);  /* anything^0 */

	/* Caesar must be binary-safe: round-trip restores every byte, even the
	 * ones that wrap past 255 (0xFF + key) or hit 0x00 / '\n' */
	memcpy(orig, msg, sizeof(msg));
	caesar_encrypt(msg, (int)sizeof(msg), 200);
	if (memcmp(msg, orig, sizeof(msg)) == 0) {
		printf("  [XX] caesar_encrypt left the bytes unchanged\n");
		fails++;
	}
	caesar_decrypt(msg, (int)sizeof(msg), 200);
	if (memcmp(msg, orig, sizeof(msg)) == 0) {
		printf("  [OK] caesar round-trip restores all bytes (binary-safe)\n");
	} else {
		printf("  [XX] caesar round-trip mismatch\n");
		fails++;
	}

	/* known shift: +1 turns ABC into BCD */
	caesar_encrypt(ab, 3, 1);
	if (ab[0] == 'B' && ab[1] == 'C' && ab[2] == 'D') {
		printf("  [OK] caesar +1: ABC -> BCD\n");
	} else {
		printf("  [XX] caesar +1 wrong: %c%c%c\n", ab[0], ab[1], ab[2]);
		fails++;
	}

	/* Diffie-Hellman: two parties with different secrets must reach the SAME
	 * shared number and the SAME derived key (the whole point of DH). */
	{
		unsigned long long as = 123456789ULL, bs = 987654321ULL;
		unsigned long long apub = dh_public(as), bpub = dh_public(bs);
		unsigned long long ash = dh_shared(bpub, as);   /* Alice computes B^a */
		unsigned long long bsh = dh_shared(apub, bs);   /* Bob   computes A^b */
		unsigned char k = dh_derive_key(ash);
		unsigned char m[] = "secret\n";
		unsigned char o[sizeof(m)];

		if (ash == bsh && ash != 0)
			printf("  [OK] DH shared secret agrees (%llu)\n", ash);
		else { printf("  [XX] DH mismatch: %llu vs %llu\n", ash, bsh); fails++; }

		if (k == dh_derive_key(bsh) && k != 0)
			printf("  [OK] DH derived key agrees, non-zero (%u)\n", k);
		else { printf("  [XX] DH key mismatch / zero\n"); fails++; }

		/* end-to-end: encrypt with one side's key, decrypt restores it */
		memcpy(o, m, sizeof(m));
		caesar_encrypt(m, (int)sizeof(m) - 1, k);
		caesar_decrypt(m, (int)sizeof(m) - 1, k);
		if (memcmp(m, o, sizeof(m)) == 0)
			printf("  [OK] DH key + Caesar round-trip end-to-end\n");
		else { printf("  [XX] DH+Caesar round-trip failed\n"); fails++; }
	}

	/* Wire framing: two frames packed into one buffer round-trip back out,
	 * the wire bytes are encrypted, and a partial frame waits for more. */
	{
		unsigned char wire[700], out[400];
		const char *m1 = "MSG ola mundo\n";
		const char *m2 = "OK Welcome, alice (admin)\n";
		unsigned char key = 137;
		int w = 0, blen, n;

		n = frame_build(wire + w, (int)sizeof(wire) - w,
		                (const unsigned char *)m1, (int)strlen(m1), key, CIPHER_CAESAR);
		w += n;
		n = frame_build(wire + w, (int)sizeof(wire) - w,
		                (const unsigned char *)m2, (int)strlen(m2), key, CIPHER_CAESAR);
		w += n;
		blen = w;

		if (memcmp(wire + 2, m1, strlen(m1)) == 0) {
			printf("  [XX] frame payload is NOT encrypted on the wire\n");
			fails++;
		} else {
			printf("  [OK] frame payload is encrypted on the wire\n");
		}

		n = frame_take(wire, &blen, out, (int)sizeof(out), key, CIPHER_CAESAR);
		if (n == (int)strlen(m1) && memcmp(out, m1, n) == 0)
			printf("  [OK] frame 1 decoded back to plaintext\n");
		else { printf("  [XX] frame 1 decode wrong (n=%d)\n", n); fails++; }

		n = frame_take(wire, &blen, out, (int)sizeof(out), key, CIPHER_CAESAR);
		if (n == (int)strlen(m2) && memcmp(out, m2, n) == 0)
			printf("  [OK] frame 2 decoded back to plaintext\n");
		else { printf("  [XX] frame 2 decode wrong (n=%d)\n", n); fails++; }

		if (frame_take(wire, &blen, out, (int)sizeof(out), key, CIPHER_CAESAR) == -1 && blen == 0)
			printf("  [OK] buffer fully drained after both frames\n");
		else { printf("  [XX] buffer not drained (blen=%d)\n", blen); fails++; }

		/* a lone header byte is an incomplete frame: wait, don't consume */
		blen = 1;
		wire[0] = 0x05;
		if (frame_take(wire, &blen, out, (int)sizeof(out), key, CIPHER_CAESAR) == -1 && blen == 1)
			printf("  [OK] partial frame waits for more bytes\n");
		else { printf("  [XX] partial frame mishandled (blen=%d)\n", blen); fails++; }

		/* tamper: flip a byte in a freshly built frame -> MAC rejects it (-2) */
		blen = frame_build(wire, (int)sizeof(wire),
		                   (const unsigned char *)"pay alice 100", 13, key, CIPHER_CAESAR);
		wire[4] ^= 0x01;                 /* corrupt one ciphertext byte */
		if (frame_take(wire, &blen, out, (int)sizeof(out), key, CIPHER_CAESAR) == -2)
			printf("  [OK] tampered frame rejected by MAC (-2)\n");
		else { printf("  [XX] tampered frame NOT rejected\n"); fails++; }

		/* the same round-trip under the XOR cipher (F13 second method) */
		blen = frame_build(wire, (int)sizeof(wire),
		                   (const unsigned char *)m1, (int)strlen(m1), key, CIPHER_XOR);
		n = frame_take(wire, &blen, out, (int)sizeof(out), key, CIPHER_XOR);
		if (n == (int)strlen(m1) && memcmp(out, m1, n) == 0)
			printf("  [OK] XOR-cipher frame round-trip\n");
		else { printf("  [XX] XOR-cipher frame failed (n=%d)\n", n); fails++; }
	}

	/* F13 second symmetric: XOR keystream is self-inverse and binary-safe */
	{
		unsigned char m[] = {'X', 0x00, 0xFF, '\n', 0x80, 'z'};
		unsigned char o[sizeof(m)];

		memcpy(o, m, sizeof(m));
		xor_crypt(m, (int)sizeof(m), 99);
		if (memcmp(m, o, sizeof(m)) == 0) { printf("  [XX] xor left bytes unchanged\n"); fails++; }
		xor_crypt(m, (int)sizeof(m), 99);
		if (memcmp(m, o, sizeof(m)) == 0)
			printf("  [OK] xor keystream round-trip (self-inverse, binary-safe)\n");
		else { printf("  [XX] xor round-trip mismatch\n"); fails++; }
	}

	/* F13 asymmetric: Toy RSA per character, with the CORRECT vector (3000) */
	check_ull("rsa_encrypt('H'=72)", rsa_encrypt_char(72),  3000);
	check_ull("rsa_decrypt(3000)",   rsa_decrypt_char(3000),  72);
	{
		int ch, bad = 0;
		for (ch = 32; ch < 127; ch++)
			if (rsa_decrypt_char(rsa_encrypt_char((unsigned char)ch)) != (unsigned long long)ch)
				bad++;
		if (bad == 0) printf("  [OK] RSA round-trips every printable ASCII char\n");
		else { printf("  [XX] RSA failed for %d chars\n", bad); fails++; }
	}

	/* F13 integrity: deterministic, changes on tamper, depends on the key */
	{
		unsigned char a1[] = "transfer 100 to bob";
		unsigned char a2[] = "transfer 900 to bob";   /* one digit flipped */
		unsigned short m1 = mac16(a1, (int)sizeof(a1) - 1, 55);
		unsigned short m2 = mac16(a2, (int)sizeof(a2) - 1, 55);

		if (m1 == mac16(a1, (int)sizeof(a1) - 1, 55)) printf("  [OK] MAC is deterministic\n");
		else { printf("  [XX] MAC not deterministic\n"); fails++; }
		if (m1 != m2) printf("  [OK] MAC changes when a byte is tampered\n");
		else { printf("  [XX] MAC collides on a tampered message\n"); fails++; }
		if (mac16(a1, (int)sizeof(a1) - 1, 55) != mac16(a1, (int)sizeof(a1) - 1, 56))
			printf("  [OK] MAC depends on the key (authenticity)\n");
		else { printf("  [XX] MAC ignores the key\n"); fails++; }
	}

	if (fails) {
		printf("\n[crypto] FAIL (%d)\n", fails);
		return 1;
	}
	printf("\n[crypto] PASS\n");
	return 0;
}
