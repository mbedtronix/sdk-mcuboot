/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 mbedtronix
 */

/*
 * ML-DSA (FIPS 204) signature verification.
 *
 * The parameter set is fixed at build time by MCUBOOT_SIGN_ML_DSA_LEVEL
 * (44, 65 or 87). The implementation is selected with:
 *
 * - MCUBOOT_ML_DSA_NATIVE: mldsa-native from ext/mldsa-native, built by
 *   boot/bootutil/src/ml_dsa_native.c.
 * - MCUBOOT_ML_DSA_PSA: the PSA Crypto API, with the PQC extension, in
 *   boot/bootutil/src/ml_dsa_psa.c.
 */

#ifndef __BOOTUTIL_CRYPTO_ML_DSA_H_
#define __BOOTUTIL_CRYPTO_ML_DSA_H_

#include <stddef.h>
#include <stdint.h>

#include "mcuboot_config/mcuboot_config.h"

#if defined(MCUBOOT_ML_DSA_NATIVE) + defined(MCUBOOT_ML_DSA_PSA) != 1
#error "ML-DSA needs one implementation: MCUBOOT_ML_DSA_NATIVE or MCUBOOT_ML_DSA_PSA"
#endif

#if MCUBOOT_SIGN_ML_DSA_LEVEL == 44
#define BOOTUTIL_ML_DSA_PK_LEN  1312
#define BOOTUTIL_ML_DSA_SIG_LEN 2420
#elif MCUBOOT_SIGN_ML_DSA_LEVEL == 65
#define BOOTUTIL_ML_DSA_PK_LEN  1952
#define BOOTUTIL_ML_DSA_SIG_LEN 3309
#elif MCUBOOT_SIGN_ML_DSA_LEVEL == 87
#define BOOTUTIL_ML_DSA_PK_LEN  2592
#define BOOTUTIL_ML_DSA_SIG_LEN 4627
#else
#error "MCUBOOT_SIGN_ML_DSA_LEVEL must be 44, 65 or 87"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Verify a pure ML-DSA signature with an empty context string
 * (FIPS 204, Algorithm 3, ML-DSA.Verify).
 *
 * @param msg    The signed message. MCUboot passes the image digest.
 * @param mlen   Length of msg.
 * @param sig    The signature.
 * @param slen   Length of sig; must be BOOTUTIL_ML_DSA_SIG_LEN.
 * @param pk     The raw public key.
 * @param pklen  Length of pk; must be BOOTUTIL_ML_DSA_PK_LEN.
 *
 * @return 0 if the signature is valid, a negative value otherwise.
 */
int bootutil_ml_dsa_verify(const uint8_t *msg, size_t mlen,
                           const uint8_t *sig, size_t slen,
                           const uint8_t *pk, size_t pklen);

#ifdef __cplusplus
}
#endif

#endif /* __BOOTUTIL_CRYPTO_ML_DSA_H_ */
