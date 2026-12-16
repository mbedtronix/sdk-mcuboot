- bootutil: Add verification of ML-DSA (FIPS 204) image signatures,
  enabled with `MCUBOOT_SIGN_ML_DSA` and `MCUBOOT_SIGN_ML_DSA_LEVEL`
  (44, 65 or 87).  Verification uses mldsa-native v2.1.0, added in
  `ext/mldsa-native`, and its working memory and the signature buffer
  are static.  See `docs/ml-dsa.md`.
