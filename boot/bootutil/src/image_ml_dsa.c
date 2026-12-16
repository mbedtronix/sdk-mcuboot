/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 mbedtronix
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "mcuboot_config/mcuboot_config.h"

#ifdef MCUBOOT_SIGN_ML_DSA

#include "bootutil/bootutil_log.h"
#include "bootutil/crypto/ml_dsa.h"
#include "bootutil/crypto/sha.h"
#include "bootutil/fault_injection_hardening.h"
#include "bootutil/sign_key.h"
#include "bootutil_priv.h"

BOOT_LOG_MODULE_DECLARE(mcuboot);

/*
 * ML-DSA image signatures are computed over the image digest (the payload of
 * the SHA TLV), as pure ML-DSA with an empty context string.
 */

#if defined(MCUBOOT_SIGN_PURE)
#error "MCUBOOT_SIGN_PURE is not supported with ML-DSA"
#endif

#if defined(MCUBOOT_BUILTIN_KEY)
#error "MCUBOOT_BUILTIN_KEY is not supported with ML-DSA"
#endif

#if defined(MCUBOOT_HW_KEY)
#error "MCUBOOT_HW_KEY is not supported with ML-DSA"
#endif

#if !defined(MCUBOOT_KEY_IMPORT_BYPASS_ASN)
/*
 * The embedded public key is a DER SubjectPublicKeyInfo (RFC 9881):
 *
 *   SEQUENCE {
 *     SEQUENCE { OBJECT IDENTIFIER id-ml-dsa-<level> }
 *     BIT STRING { <raw public key> }
 *   }
 *
 * The algorithm has no parameters and the raw key has a fixed length, so all
 * keys of one parameter set share the same 22 bytes of DER before the raw
 * key. Comparing those bytes and the total length checks the whole encoding.
 */
#if MCUBOOT_SIGN_ML_DSA_LEVEL == 44
#define ML_DSA_OID_LAST 0x11 /* id-ml-dsa-44: 2.16.840.1.101.3.4.3.17 */
#elif MCUBOOT_SIGN_ML_DSA_LEVEL == 65
#define ML_DSA_OID_LAST 0x12 /* id-ml-dsa-65: 2.16.840.1.101.3.4.3.18 */
#else
#define ML_DSA_OID_LAST 0x13 /* id-ml-dsa-87: 2.16.840.1.101.3.4.3.19 */
#endif

#define ML_DSA_SPKI_PREFIX_LEN 22
#define ML_DSA_SPKI_LEN        (ML_DSA_SPKI_PREFIX_LEN + BOOTUTIL_ML_DSA_PK_LEN)
#define ML_DSA_SPKI_SEQ_LEN    (ML_DSA_SPKI_LEN - 4)
#define ML_DSA_BIT_STRING_LEN  (BOOTUTIL_ML_DSA_PK_LEN + 1)

static const uint8_t ml_dsa_spki_prefix[ML_DSA_SPKI_PREFIX_LEN] = {
    /* SEQUENCE */
    0x30, 0x82, (ML_DSA_SPKI_SEQ_LEN >> 8) & 0xff, ML_DSA_SPKI_SEQ_LEN & 0xff,
    /* SEQUENCE { OBJECT IDENTIFIER } */
    0x30, 0x0b,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, ML_DSA_OID_LAST,
    /* BIT STRING, no unused bits */
    0x03, 0x82, (ML_DSA_BIT_STRING_LEN >> 8) & 0xff, ML_DSA_BIT_STRING_LEN & 0xff,
    0x00,
};
#endif /* !MCUBOOT_KEY_IMPORT_BYPASS_ASN */

fih_ret
bootutil_verify_sig(uint8_t *hash, uint32_t hlen, uint8_t *sig, size_t slen,
                    uint8_t key_id)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    const uint8_t *pubkey;
    unsigned int pubkey_len;
    int rc;

    BOOT_LOG_DBG("bootutil_verify_sig: ML-DSA-%d key_id %d",
                 MCUBOOT_SIGN_ML_DSA_LEVEL, (int)key_id);

    if (hlen != IMAGE_HASH_SIZE) {
        BOOT_LOG_DBG("bootutil_verify_sig: expected hash len %d, got %u",
                     IMAGE_HASH_SIZE, (unsigned int)hlen);
        goto out;
    }

    if (slen != BOOTUTIL_ML_DSA_SIG_LEN) {
        BOOT_LOG_DBG("bootutil_verify_sig: expected slen %d, got %u",
                     BOOTUTIL_ML_DSA_SIG_LEN, (unsigned int)slen);
        goto out;
    }

    pubkey = bootutil_keys[key_id].key;
    pubkey_len = *bootutil_keys[key_id].len;

#if !defined(MCUBOOT_KEY_IMPORT_BYPASS_ASN)
    if (pubkey_len != ML_DSA_SPKI_LEN ||
        memcmp(pubkey, ml_dsa_spki_prefix, sizeof(ml_dsa_spki_prefix)) != 0) {
        BOOT_LOG_DBG("bootutil_verify_sig: key %d is not an ML-DSA-%d key",
                     (int)key_id, MCUBOOT_SIGN_ML_DSA_LEVEL);
        goto out;
    }

    pubkey += sizeof(ml_dsa_spki_prefix);
#else
    /* Use the last BOOTUTIL_ML_DSA_PK_LEN bytes of the key as the raw key,
     * without checking the encoding or the algorithm.
     */
    BOOT_LOG_DBG("bootutil_verify_sig: bypass ASN1");
    if (pubkey_len < BOOTUTIL_ML_DSA_PK_LEN) {
        goto out;
    }

    pubkey += pubkey_len - BOOTUTIL_ML_DSA_PK_LEN;
#endif /* !MCUBOOT_KEY_IMPORT_BYPASS_ASN */

    rc = bootutil_ml_dsa_verify(hash, hlen, sig, slen, pubkey, BOOTUTIL_ML_DSA_PK_LEN);
    fih_rc = fih_ret_encode_zero_equality(rc);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        BOOT_LOG_DBG("bootutil_verify_sig: ML-DSA verification failed %d", rc);
        FIH_SET(fih_rc, FIH_FAILURE);
    }

out:
    FIH_RET(fih_rc);
}

#endif /* MCUBOOT_SIGN_ML_DSA */
