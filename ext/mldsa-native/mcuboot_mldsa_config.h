/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 mbedtronix
 */

/*
 * mldsa-native configuration for MCUboot.
 *
 * boot/bootutil/src/ml_dsa_native.c includes mldsa_native.c with
 * MLD_CONFIG_FILE set to this file. Only signature verification is built,
 * for the single parameter set in MCUBOOT_SIGN_ML_DSA_LEVEL. See
 * mldsa_native.h and the upstream mldsa_native_config.h for the meaning of
 * each option.
 */

#ifndef __MCUBOOT_MLDSA_CONFIG_H__
#define __MCUBOOT_MLDSA_CONFIG_H__

#include "mcuboot_config/mcuboot_config.h"

#if !defined(MCUBOOT_SIGN_ML_DSA_LEVEL) || \
    (MCUBOOT_SIGN_ML_DSA_LEVEL != 44 && MCUBOOT_SIGN_ML_DSA_LEVEL != 65 && \
     MCUBOOT_SIGN_ML_DSA_LEVEL != 87)
#error "MCUBOOT_SIGN_ML_DSA_LEVEL must be 44, 65 or 87"
#endif

#define MLD_CONFIG_PARAMETER_SET MCUBOOT_SIGN_ML_DSA_LEVEL

/* Avoid symbol clashes with another copy of mldsa-native in the same image,
 * for example inside a PSA crypto implementation.
 */
#define MLD_CONFIG_NAMESPACE_PREFIX bootutil_mldsa

/* Verification only: no key generation, no signing, no RNG. */
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API

/* The whole library is one translation unit (ml_dsa_native.c), so the
 * internal functions need not be visible outside of it.
 */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

/* Portable C only: no assembly, no intrinsics, no inline assembly. */
#define MLD_CONFIG_NO_ASM

/* Trade some speed for RAM. With this option, verification allocates at most
 * MLD_TOTAL_ALLOC_<level>_VERIFY bytes (9120, 10208 or 12512).
 */
#define MLD_CONFIG_REDUCE_RAM

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>

/* Large working structures come from a buffer that ml_dsa_native.c passes in
 * through the context parameter, rather than from the stack. mldsa-native
 * frees them in reverse order of allocation, and a failed allocation makes
 * verification fail.
 */
struct bootutil_ml_dsa_arena;

#define MLD_CONFIG_CONTEXT_PARAMETER
#define MLD_CONFIG_CONTEXT_PARAMETER_TYPE struct bootutil_ml_dsa_arena *
#define MLD_CONFIG_CUSTOM_ALLOC_FREE

static void *bootutil_ml_dsa_alloc(struct bootutil_ml_dsa_arena *arena, size_t size);
static void bootutil_ml_dsa_free(struct bootutil_ml_dsa_arena *arena, void *ptr, size_t size);

#define MLD_CUSTOM_ALLOC(v, T, N, context) \
    T *(v) = (T *)bootutil_ml_dsa_alloc((context), sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N, context) \
    bootutil_ml_dsa_free((context), (v), sizeof(T) * (N))

/* MLD_CONFIG_NO_ASM removes the default zeroization, which relies on inline
 * assembly. Verification handles public data only, so a plain volatile loop
 * is enough.
 */
#define MLD_CONFIG_CUSTOM_ZEROIZE

static inline void
mld_zeroize(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;

    while (len > 0) {
        *p++ = 0;
        len--;
    }
}
#endif /* !__ASSEMBLER__ */

#endif /* __MCUBOOT_MLDSA_CONFIG_H__ */
