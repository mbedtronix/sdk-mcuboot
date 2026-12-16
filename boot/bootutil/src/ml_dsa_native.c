/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026 mbedtronix
 */

/*
 * ML-DSA verification with mldsa-native.
 *
 * The library in ext/mldsa-native is compiled here as a single translation
 * unit, configured by ext/mldsa-native/mcuboot_mldsa_config.h. A port that
 * enables MCUBOOT_ML_DSA_NATIVE compiles this file with ext/mldsa-native on
 * its include path.
 */

#include <stddef.h>
#include <stdint.h>

#include "mcuboot_config/mcuboot_config.h"

#if defined(MCUBOOT_SIGN_ML_DSA) && defined(MCUBOOT_ML_DSA_NATIVE)

#include "bootutil/crypto/ml_dsa.h"

#define MLD_CONFIG_FILE "mcuboot_mldsa_config.h"

/* Keep mldsa-native's level-independent macros, such as MLD_ALIGN and
 * MLD_ALIGN_UP, defined after the single-file build below.
 */
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#include "mldsa/mldsa_native.h"

/* The single-file build undefines the constants of mldsa_native.h at its end,
 * so record the size of the working buffer first.
 */
enum {
#if MCUBOOT_SIGN_ML_DSA_LEVEL == 44
    ML_DSA_ARENA_SIZE = MLD_TOTAL_ALLOC_44_VERIFY,
#elif MCUBOOT_SIGN_ML_DSA_LEVEL == 65
    ML_DSA_ARENA_SIZE = MLD_TOTAL_ALLOC_65_VERIFY,
#else
    ML_DSA_ARENA_SIZE = MLD_TOTAL_ALLOC_87_VERIFY,
#endif
};

#include "mldsa/mldsa_native.c"

/*
 * Working buffer for mldsa-native, passed to the allocation hooks through the
 * context parameter. Blocks are handed out from the bottom up and freed in
 * reverse order, so one offset tracks the used part. Every block is aligned
 * like mldsa-native's own types (MLD_ALIGN).
 */
struct bootutil_ml_dsa_arena {
    uint8_t *buf;
    size_t size;
    size_t used;
};

/*
 * On a target the buffer is static, so its size shows up at link time and
 * the stack stays small. The simulator runs boots in parallel threads and
 * keeps it on the stack instead (like TARGET_STATIC in bootutil_loader.h).
 */
#if !defined(__BOOTSIM__)
#define ML_DSA_ARENA_STORAGE static
#else
#define ML_DSA_ARENA_STORAGE
#endif

static void *
bootutil_ml_dsa_alloc(struct bootutil_ml_dsa_arena *arena, size_t size)
{
    size_t need;
    void *ptr;

    if (size > arena->size) {
        return NULL;
    }

    need = MLD_ALIGN_UP(size);
    if (need > arena->size - arena->used) {
        return NULL;
    }

    ptr = &arena->buf[arena->used];
    arena->used += need;

    return ptr;
}

static void
bootutil_ml_dsa_free(struct bootutil_ml_dsa_arena *arena, void *ptr, size_t size)
{
    size_t need;

    if (ptr == NULL) {
        return;
    }

    /* Only the most recent block can be released. Any other block stays in
     * use until the verification ends.
     */
    need = MLD_ALIGN_UP(size);
    if ((uint8_t *)ptr + need == &arena->buf[arena->used]) {
        arena->used -= need;
    }
}

int
bootutil_ml_dsa_verify(const uint8_t *msg, size_t mlen,
                       const uint8_t *sig, size_t slen,
                       const uint8_t *pk, size_t pklen)
{
    ML_DSA_ARENA_STORAGE MLD_ALIGN uint8_t buf[MLD_ALIGN_UP(ML_DSA_ARENA_SIZE)];
    struct bootutil_ml_dsa_arena arena = {
        .buf = buf,
        .size = sizeof(buf),
        .used = 0,
    };

    if (slen != BOOTUTIL_ML_DSA_SIG_LEN || pklen != BOOTUTIL_ML_DSA_PK_LEN) {
        return -1;
    }

    /* MLD_API_NAMESPACE(verify) with the prefix set in the configuration:
     * pure ML-DSA with an empty context string.
     */
    return bootutil_mldsa_verify(sig, msg, mlen, NULL, 0, pk, &arena);
}

#endif /* MCUBOOT_SIGN_ML_DSA && MCUBOOT_ML_DSA_NATIVE */
