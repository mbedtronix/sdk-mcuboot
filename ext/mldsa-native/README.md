# mldsa-native

This directory holds the portable C part of
[mldsa-native](https://github.com/pq-code-package/mldsa-native), a FIPS 204
ML-DSA implementation from the PQ Code Package. MCUboot uses it to verify
ML-DSA image signatures (`MCUBOOT_SIGN_ML_DSA`).

- Version: v2.1.0
- Commit: `c9999d77599a9f0f0281ad745ad59a83f177b22c`
- License: Apache-2.0 OR ISC OR MIT (see `LICENSE`)

## Contents

`mldsa/` is a verbatim copy of these parts of the upstream `mldsa/` directory:

- `mldsa_native.c` and `mldsa_native.h`;
- `src/*.c`, `src/*.h` and `src/zetas.inc`;
- `src/fips202/*.c` and `src/fips202/*.h`.

The native backends (`src/native/`, `src/fips202/native/` and
`mldsa_native_asm.S`) and the default configuration file are not imported.
There are no local changes.

`mcuboot_mldsa_config.h` is MCUboot's own configuration file. It builds
verification only, for the parameter set in `MCUBOOT_SIGN_ML_DSA_LEVEL`, with
the reduced-RAM option and a static working buffer instead of stack
allocations. `boot/bootutil/src/ml_dsa_native.c` compiles the library as a
single translation unit with this configuration, so a port only adds that
file and this directory to its include path.

## Updating

```
git clone --branch vX.Y.Z https://github.com/pq-code-package/mldsa-native
ext/mldsa-native/import.sh mldsa-native
```

Then update the version and commit above, and check `mcuboot_mldsa_config.h`
against the release notes for renamed or new configuration options.
