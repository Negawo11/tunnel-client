#include <stdio.h>
#include <string.h>
#include "crypto_api.h"
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

volatile crypto_int16 crypto_int16_optblocker;
volatile crypto_int32 crypto_int32_optblocker;
volatile crypto_int64 crypto_int64_optblocker;

// One fixed-size operation per process, with key material only on binary pipes.
int main(int argc, char **argv) {
    unsigned char pk[crypto_kem_sntrup761_PUBLICKEYBYTES];
    unsigned char sk[crypto_kem_sntrup761_SECRETKEYBYTES];
    unsigned char ct[crypto_kem_sntrup761_CIPHERTEXTBYTES];
    unsigned char secret[crypto_kem_sntrup761_BYTES];

    if (argc != 2) return 1;
#ifdef _WIN32
    if (_setmode(_fileno(stdin), _O_BINARY) == -1 ||
        _setmode(_fileno(stdout), _O_BINARY) == -1) return 1;
#endif
    if (strcmp(argv[1], "keypair") == 0) {
        if (crypto_kem_sntrup761_keypair(pk, sk) != 0) return 1;
        if (fwrite(pk, sizeof pk, 1, stdout) != 1) return 1;
        return fwrite(sk, sizeof sk, 1, stdout) != 1;
    }
    if (strcmp(argv[1], "encapsulate") == 0) {
        if (fread(pk, sizeof pk, 1, stdin) != 1) return 1;
        if (crypto_kem_sntrup761_enc(ct, secret, pk) != 0) return 1;
        if (fwrite(ct, sizeof ct, 1, stdout) != 1) return 1;
    } else if (strcmp(argv[1], "decapsulate") == 0) {
        if (fread(sk, sizeof sk, 1, stdin) != 1) return 1;
        if (fread(ct, sizeof ct, 1, stdin) != 1) return 1;
        if (crypto_kem_sntrup761_dec(secret, ct, sk) != 0) return 1;
    } else {
        return 1;
    }
    return fwrite(secret, sizeof secret, 1, stdout) != 1;
}
