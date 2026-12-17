/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 mbedtronix
 */

/*
 * ML-DSA verification with the PSA Crypto API.
 *
 * This needs the post-quantum extension of the API (PSA_ALG_ML_DSA). The
 * public key is imported as a volatile key for each verification.
 */

#include <stddef.h>
#include <stdint.h>

#include "mcuboot_config/mcuboot_config.h"

#if defined(MCUBOOT_SIGN_ML_DSA) && defined(MCUBOOT_ML_DSA_PSA)

#include <psa/crypto.h>

#include "bootutil/bootutil_log.h"
#include "bootutil/crypto/ml_dsa.h"

BOOT_LOG_MODULE_DECLARE(mcuboot);

/* The PSA Crypto API expresses the parameter set as the size of the seed that
 * belongs to its security category.
 */
#if MCUBOOT_SIGN_ML_DSA_LEVEL == 44
#define ML_DSA_PSA_KEY_BITS 128
#elif MCUBOOT_SIGN_ML_DSA_LEVEL == 65
#define ML_DSA_PSA_KEY_BITS 192
#else
#define ML_DSA_PSA_KEY_BITS 256
#endif

int
bootutil_ml_dsa_verify(const uint8_t *msg, size_t mlen,
                       const uint8_t *sig, size_t slen,
                       const uint8_t *pk, size_t pklen)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    psa_status_t status;

    if (slen != BOOTUTIL_ML_DSA_SIG_LEN || pklen != BOOTUTIL_ML_DSA_PK_LEN) {
        return -1;
    }

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        BOOT_LOG_ERR("PSA crypto init failed %d", (int)status);
        return -1;
    }

    psa_set_key_type(&attributes, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);
    psa_set_key_bits(&attributes, ML_DSA_PSA_KEY_BITS);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attributes, PSA_ALG_ML_DSA);

    status = psa_import_key(&attributes, pk, pklen, &key_id);
    if (status != PSA_SUCCESS) {
        BOOT_LOG_ERR("ML-DSA key import failed %d", (int)status);
        return -1;
    }

    /* Pure ML-DSA with an empty context string. */
    status = psa_verify_message(key_id, PSA_ALG_ML_DSA, msg, mlen, sig, slen);

    if (psa_destroy_key(key_id) != PSA_SUCCESS) {
        BOOT_LOG_WRN("Failed to destroy the ML-DSA key");
    }

    return status == PSA_SUCCESS ? 0 : -1;
}

#endif /* MCUBOOT_SIGN_ML_DSA && MCUBOOT_ML_DSA_PSA */
