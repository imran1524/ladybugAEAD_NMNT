#ifndef CRYPTO_AEAD_H
#define CRYPTO_AEAD_H

#include "api.h"
#include <stddef.h>
#include <stdint.h>

/**
 * Encrypts a message m with associated data ad.
 *
 * The output buffer c is written with the ciphertext followed by the tag.
 * The total length is stored in clen.
 *
 * Parameters:
 *   c      - Output buffer (at least mlen + CRYPTO_ABYTES bytes)
 *   clen   - Pointer to output length
 *   m      - Input plaintext
 *   mlen   - Length of plaintext (in bytes)
 *   ad     - Associated data (can be NULL if adlen is 0)
 *   adlen  - Length of associated data (in bytes)
 *   nsec   - Not used (set to NULL)
 *   npub   - Public nonce (CRYPTO_NPUBBYTES bytes)
 *   k      - Secret key (CRYPTO_KEYBYTES bytes)
 *
 * Returns 0 on success.
 */
int crypto_aead_encrypt(
    unsigned char *c, unsigned long long *clen,
    const unsigned char *m, unsigned long long mlen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *nsec,
    const unsigned char *npub,
    const unsigned char *k
);

/**
 * Decrypts a ciphertext c (which contains the tag appended) with associated data ad.
 *
 * The output buffer m is written with the recovered plaintext.
 * The plaintext length is stored in mlen.
 *
 * Returns 0 on successful decryption and authentication;
 * returns -1 if authentication fails.
 *
 * Parameters:
 *   m      - Output buffer (at least clen - CRYPTO_ABYTES bytes)
 *   mlen   - Pointer to output length
 *   nsec   - Not used (set to NULL)
 *   c      - Input ciphertext (ciphertext || tag)
 *   clen   - Total length of input (in bytes)
 *   ad     - Associated data (can be NULL if adlen is 0)
 *   adlen  - Length of associated data (in bytes)
 *   npub   - Public nonce (CRYPTO_NPUBBYTES bytes)
 *   k      - Secret key (CRYPTO_KEYBYTES bytes)
 */
int crypto_aead_decrypt(
    unsigned char *m, unsigned long long *mlen,
    unsigned char *nsec,
    const unsigned char *c, unsigned long long clen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *npub,
    const unsigned char *k
);

#endif /* CRYPTO_AEAD_H */
