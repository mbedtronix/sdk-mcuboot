"""
ML-DSA (FIPS 204) key management
"""

# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import base64
import binascii

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from .general import KeyClass

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # cryptography < 48
    mldsa = None

UNSUPPORTED_MESSAGE = (
    "ML-DSA keys require the cryptography package version 48 or later, "
    "built with ML-DSA support (the wheels on PyPI are)."
)

FORMAT_MESSAGE = (
    "ML-DSA private keys must use the seed-only format of RFC 9881. "
    "Convert a key written by OpenSSL 3.5 with `openssl pkey -in KEY "
    "-provparam ml-dsa.output_formats=seed-only -out NEWKEY`; a key "
    "stored without its seed cannot be used."
)

# Signature sizes in bytes, from FIPS 204, Table 2.
SIG_LEN = {44: 2420, 65: 3309, 87: 4627}

# DER encoding of the ML-DSA algorithm identifiers from RFC 9881,
# id-ml-dsa-44/65/87 (2.16.840.1.101.3.4.3.17/18/19), without the last
# byte, which selects the parameter set.
_OID_PREFIX = bytes.fromhex("06096086480165030403")
_OID_LAST_BYTES = (b"\x11", b"\x12", b"\x13")


def _check_support() -> bool:
    if mldsa is None:
        return False
    try:
        mldsa.MLDSA44PrivateKey.from_seed_bytes(bytes(32))
    except UnsupportedAlgorithm:
        return False
    return True


ML_DSA_SUPPORTED = _check_support()


class MLDSAUsageError(Exception):
    pass


def is_ml_dsa_pem(data: bytes) -> bool:
    """Return whether data is a PEM key with an ML-DSA algorithm identifier.

    Used to report a missing ML-DSA implementation clearly, rather than as
    an unknown key type."""
    body = b"".join(line for line in data.splitlines() if not line.startswith(b"-----"))
    try:
        der = base64.b64decode(body, validate=False)
    except (binascii.Error, ValueError):
        return False
    pos = der.find(_OID_PREFIX)
    if pos < 0:
        return False
    pos += len(_OID_PREFIX)
    return der[pos:pos + 1] in _OID_LAST_BYTES


class MLDSAPublic(KeyClass):
    """Wrapper around an ML-DSA public key.

    Subclasses fix the parameter set in `level`: 44, 65 or 87."""

    level = 0

    def __init__(self, key):
        self.key = key

    def shortname(self):
        # A bootloader verifies one parameter set, so the symbol names
        # do not need to include it.
        return "ml_dsa"

    def _unsupported(self, name):
        raise MLDSAUsageError(f"Operation {name} requires private key")

    def _get_public(self):
        return self.key

    def get_public_bytes(self):
        # The key is embedded into MCUboot in "SubjectPublicKeyInfo"
        # format, as defined in RFC 9881.
        return self._get_public().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo)

    def get_public_pem(self):
        return self._get_public().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo)

    def get_private_bytes(self, minimal, format):
        self._unsupported('get_private_bytes')

    def export_private(self, path, passwd=None):
        self._unsupported('export_private')

    def export_public(self, path):
        """Write the public key to the given file."""
        with open(path, 'wb') as f:
            f.write(self.get_public_pem())

    def sig_type(self):
        return f"ML_DSA_{self.level}"

    def sig_tlv(self):
        return "ML_DSA"

    def sig_len(self):
        return SIG_LEN[self.level]

    def verify_digest(self, signature, digest):
        """Verify that signature is valid for given digest.

        The digest is the ML-DSA message, signed with an empty context
        string. Raises InvalidSignature if the signature is not valid."""
        self._get_public().verify(signature, digest)


class MLDSA(MLDSAPublic):
    """Wrapper around an ML-DSA private key."""

    @classmethod
    def generate(cls) -> MLDSA:
        if not ML_DSA_SUPPORTED:
            raise MLDSAUsageError(UNSUPPORTED_MESSAGE)
        private_class = getattr(mldsa, f"MLDSA{cls.level}PrivateKey")
        return cls(private_class.generate())

    def _get_public(self):
        return self.key.public_key()

    def get_private_bytes(self, minimal, format):
        raise MLDSAUsageError(f"Operation not supported with {self.sig_type()} keys")

    def export_private(self, path, passwd=None):
        """
        Write the private key to the given file, protecting it with the
        optional password. The key is written in the PKCS#8 seed format
        from RFC 9881.
        """
        if passwd is None:
            enc = serialization.NoEncryption()
        else:
            enc = serialization.BestAvailableEncryption(passwd)
        pem = self.key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=enc)
        with open(path, 'wb') as f:
            f.write(pem)

    def sign_digest(self, digest: bytes) -> bytes:
        """Return the ML-DSA signature of digest, with an empty context."""
        return self.key.sign(digest)


class MLDSA44Public(MLDSAPublic):
    level = 44


class MLDSA65Public(MLDSAPublic):
    level = 65


class MLDSA87Public(MLDSAPublic):
    level = 87


class MLDSA44(MLDSA, MLDSA44Public):
    level = 44


class MLDSA65(MLDSA, MLDSA65Public):
    level = 65


class MLDSA87(MLDSA, MLDSA87Public):
    level = 87


_WRAPPERS = {
    44: (MLDSA44, MLDSA44Public),
    65: (MLDSA65, MLDSA65Public),
    87: (MLDSA87, MLDSA87Public),
}


def wrap(pk):
    """Return the imgtool wrapper for a cryptography ML-DSA key.

    Returns None if pk is not an ML-DSA key."""
    if mldsa is None:
        return None
    for level, (private_wrapper, public_wrapper) in _WRAPPERS.items():
        if isinstance(pk, getattr(mldsa, f"MLDSA{level}PrivateKey")):
            return private_wrapper(pk)
        if isinstance(pk, getattr(mldsa, f"MLDSA{level}PublicKey")):
            return public_wrapper(pk)
    return None
