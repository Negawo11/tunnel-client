// Platform bindings for the unmodified OpenSSH sntrup761.c translation unit.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define USE_SNTRUP761X25519
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <bcrypt.h>
#undef small
#define explicit_bzero SecureZeroMemory
static inline void randombytes(void *data, int length) {
    if (BCryptGenRandom(NULL, data, length, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) exit(1);
}
static inline void crypto_hash_sha512(unsigned char *out, unsigned char *data, int length) {
    if (BCryptHash(BCRYPT_SHA512_ALG_HANDLE, NULL, 0, data, length, out, 64) != 0) exit(1);
}
#elif defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#include <strings.h>
#define randombytes arc4random_buf
#define crypto_hash_sha512(out, data, len) CC_SHA512(data, len, out)
#define explicit_bzero(ptr, len) memset_s(ptr, len, 0, len)
#else
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#define crypto_hash_sha512(out, data, len) SHA512(data, len, out)
#define explicit_bzero OPENSSL_cleanse
static inline void randombytes(void *data, int length) {
    if (RAND_bytes(data, length) != 1) exit(1);
}
#endif
