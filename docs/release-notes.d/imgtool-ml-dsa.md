- imgtool: Add ML-DSA (FIPS 204) image signing, with the key types
  `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87` and the new `ML_DSA` (0x27)
  signature TLV.  ML-DSA needs version 48 or later of the Python
  `cryptography` package.  Verification in the bootloader is added
  separately.
