# SPDX-License-Identifier: Apache-2.0

"""
Tests for ML-DSA (FIPS 204) keys and image signatures
"""

from __future__ import annotations

import base64
import hashlib

import click
import pytest
from click.testing import CliRunner
from cryptography.exceptions import InvalidSignature
from imgtool import image, keys
from imgtool.dumpinfo import _read_imginfo
from imgtool.keys import ml_dsa
from imgtool.main import imgtool

requires_ml_dsa = pytest.mark.skipif(
    not keys.ML_DSA_SUPPORTED,
    reason="the installed cryptography package has no ML-DSA support",
)

LEVELS = [44, 65, 87]
PRIVATE_CLASS = {44: keys.MLDSA44, 65: keys.MLDSA65, 87: keys.MLDSA87}
PUBLIC_CLASS = {44: keys.MLDSA44Public, 65: keys.MLDSA65Public, 87: keys.MLDSA87Public}

# Sizes from FIPS 204, Table 2, and encodings from RFC 9881.
SIG_LEN = {44: 2420, 65: 3309, 87: 4627}
SPKI_LEN = {44: 1334, 65: 1974, 87: 2614}
SPKI_PREFIX = {
    44: bytes.fromhex("30820532300b06096086480165030403110382052100"),
    65: bytes.fromhex("308207b2300b0609608648016503040312038207a100"),
    87: bytes.fromhex("30820a32300b060960864801650304031303820a2100"),
}
OID = {
    44: bytes.fromhex("0609608648016503040311"),
    65: bytes.fromhex("0609608648016503040312"),
    87: bytes.fromhex("0609608648016503040313"),
}
DEFAULT_HASH = {44: "SHA256", 65: "SHA512", 87: "SHA512"}
HASH_ALG = {"SHA256": hashlib.sha256, "SHA512": hashlib.sha512}

PAYLOAD = bytes(range(256)) * 4
SIGN_ARGS = [
    "--header-size", "0x400",
    "--pad-header",
    "--slot-size", "0x10000",
    "--align", "4",
    "--version", "1.2.3",
]


def der(tag: int, content: bytes) -> bytes:
    """Encode one DER element (lengths up to 64 KiB)."""
    if len(content) < 0x80:
        length = bytes([len(content)])
    elif len(content) < 0x100:
        length = bytes([0x81, len(content)])
    else:
        length = b"\x82" + len(content).to_bytes(2, "big")
    return bytes([tag]) + length + content


def private_key_pem(level: int, private_key: bytes) -> bytes:
    """Wrap an RFC 9881 ML-DSA private key CHOICE in a PKCS#8 PEM."""
    pkcs8 = der(0x30, der(0x02, b"\x00") + der(0x30, OID[level]) + der(0x04, private_key))
    body = base64.encodebytes(pkcs8)
    return b"-----BEGIN PRIVATE KEY-----\n" + body + b"-----END PRIVATE KEY-----\n"


@pytest.fixture(scope="module")
def key_files(tmp_path_factory):
    """Two keypair PEMs and a public-only PEM per parameter set."""
    if not keys.ML_DSA_SUPPORTED:
        pytest.skip("the installed cryptography package has no ML-DSA support")
    path = tmp_path_factory.mktemp("ml_dsa")
    files = {}
    for level in LEVELS:
        key = PRIVATE_CLASS[level].generate()
        priv = path / f"ml-dsa-{level}.pem"
        other = path / f"ml-dsa-{level}-other.pem"
        pub = path / f"ml-dsa-{level}-pub.pem"
        key.export_private(str(priv))
        key.export_public(str(pub))
        PRIVATE_CLASS[level].generate().export_private(str(other))
        files[level] = {"priv": priv, "other": other, "pub": pub}
    return files


def sign(tmp_path, *options):
    infile = tmp_path / "in.bin"
    outfile = tmp_path / "out.bin"
    infile.write_bytes(PAYLOAD)
    result = CliRunner().invoke(
        imgtool, ["sign", *SIGN_ARGS, *options, str(infile), str(outfile)]
    )
    return result, outfile


def read_tlvs(path) -> dict[str, bytes]:
    """Return the unprotected TLVs of a signed image, by TLV name."""
    names = {value: name for name, value in image.TLV_VALUES.items()}
    info = _read_imginfo(path)
    return {names[tlv["type"]]: tlv["data"] for tlv in info["tlv_area"]["tlvs"]}


def verify(path, key_file):
    return image.Image.verify(str(path), keys.load(key_file))[0]


@requires_ml_dsa
@pytest.mark.parametrize("level", LEVELS)
def test_key_encoding(level, key_files):
    """Keys use the RFC 9881 encodings and the right parameter set."""
    priv = keys.load(key_files[level]["priv"])
    pub = keys.load(key_files[level]["pub"])
    assert type(priv) is PRIVATE_CLASS[level]
    assert type(pub) is PUBLIC_CLASS[level]

    spki = pub.get_public_bytes()
    assert len(spki) == SPKI_LEN[level]
    assert spki.startswith(SPKI_PREFIX[level])
    assert priv.get_public_bytes() == spki

    # PKCS#8 with the 32-byte seed: SEQUENCE, version, algorithm,
    # OCTET STRING containing [0] IMPLICIT OCTET STRING (the seed).
    lines = key_files[level]["priv"].read_bytes().splitlines()
    assert lines[0] == b"-----BEGIN PRIVATE KEY-----"
    pkcs8 = base64.b64decode(b"".join(lines[1:-1]))
    assert len(pkcs8) == 54
    assert pkcs8.startswith(b"\x30\x34\x02\x01\x00\x30\x0b" + OID[level] + b"\x04\x22\x80\x20")

    result = CliRunner().invoke(
        imgtool, ["getpub", "--key", str(key_files[level]["pub"]), "--encoding", "raw"]
    )
    assert result.exit_code == 0
    assert result.stdout_bytes == spki

    assert priv.sig_tlv() == "ML_DSA"
    assert priv.sig_type() == f"ML_DSA_{level}"
    assert priv.sig_len() == SIG_LEN[level]


@requires_ml_dsa
@pytest.mark.parametrize("level", LEVELS)
def test_sign(level, key_files, tmp_path):
    """The signature is pure ML-DSA over the image digest, empty context."""
    result, outfile = sign(tmp_path, "--key", str(key_files[level]["priv"]))
    assert result.exit_code == 0, result.output

    tlvs = read_tlvs(outfile)
    hash_tlv = DEFAULT_HASH[level]
    other_hash_tlv = {"SHA256": "SHA512", "SHA512": "SHA256"}[hash_tlv]
    assert other_hash_tlv not in tlvs
    digest = tlvs[hash_tlv]
    signature = tlvs["ML_DSA"]
    assert len(signature) == SIG_LEN[level]

    pub = keys.load(key_files[level]["pub"])
    hash_alg = HASH_ALG[hash_tlv]
    assert tlvs["KEYHASH"] == hash_alg(pub.get_public_bytes()).digest()

    data = outfile.read_bytes()
    info = _read_imginfo(outfile)
    header = info["header"]
    hashed = data[:header["hdr_size"] + header["img_size"] + header["protected_tlv_size"]]
    assert digest == hash_alg(hashed).digest()

    # Check the signature directly, without imgtool's verify code.
    pub.key.verify(signature, digest)
    pub.key.verify(signature, digest, None)
    with pytest.raises(InvalidSignature):
        pub.key.verify(signature, digest, b"MCUboot")

    assert verify(outfile, key_files[level]["pub"]) == image.VerifyResult.OK
    assert verify(outfile, key_files[level]["priv"]) == image.VerifyResult.OK


@requires_ml_dsa
@pytest.mark.parametrize("level, sha, hash_tlv", [
    (44, "512", "SHA512"),
    (65, "256", "SHA256"),
    (87, "256", "SHA256"),
])
def test_sign_selected_hash(level, sha, hash_tlv, key_files, tmp_path):
    """SHA-256 and SHA-512 can be selected for every parameter set."""
    result, outfile = sign(tmp_path, "--key", str(key_files[level]["priv"]), "--sha", sha)
    assert result.exit_code == 0, result.output
    assert hash_tlv in read_tlvs(outfile)
    assert verify(outfile, key_files[level]["pub"]) == image.VerifyResult.OK


@requires_ml_dsa
@pytest.mark.parametrize("level", LEVELS)
def test_sign_sha384_rejected(level, key_files, tmp_path):
    """MCUboot uses SHA-384 only with ECDSA P-384."""
    result, outfile = sign(tmp_path, "--key", str(key_files[level]["priv"]), "--sha", "384")
    assert result.exit_code == 2
    assert f"ML_DSA_{level} can not be used with --sha 384" in result.output
    assert not outfile.exists()


@requires_ml_dsa
def test_sign_full_public_key(key_files, tmp_path):
    """--public-key-format full embeds the SubjectPublicKeyInfo."""
    result, outfile = sign(
        tmp_path, "--key", str(key_files[87]["priv"]), "--public-key-format", "full"
    )
    assert result.exit_code == 0, result.output
    tlvs = read_tlvs(outfile)
    assert tlvs["PUBKEY"] == keys.load(key_files[87]["pub"]).get_public_bytes()
    assert verify(outfile, key_files[87]["pub"]) == image.VerifyResult.OK


@requires_ml_dsa
def test_sign_pure_rejected(key_files, tmp_path):
    """Signing the whole image (--pure) is not supported for ML-DSA."""
    result, outfile = sign(tmp_path, "--key", str(key_files[65]["priv"]), "--pure")
    assert result.exit_code == 2
    assert not outfile.exists()


@requires_ml_dsa
@pytest.mark.parametrize("level", LEVELS)
def test_verify_rejects(level, key_files, tmp_path):
    """A changed image or signature, or another key, fails verification."""
    result, outfile = sign(tmp_path, "--key", str(key_files[level]["priv"]))
    assert result.exit_code == 0, result.output
    data = outfile.read_bytes()
    signature = read_tlvs(outfile)["ML_DSA"]

    bad_image = bytearray(data)
    bad_image[0x400 + 10] ^= 0x01
    outfile.write_bytes(bad_image)
    assert verify(outfile, key_files[level]["pub"]) == image.VerifyResult.INVALID_HASH

    bad_sig = bytearray(data)
    bad_sig[data.index(signature) + len(signature) // 2] ^= 0x01
    outfile.write_bytes(bad_sig)
    assert verify(outfile, key_files[level]["pub"]) == image.VerifyResult.INVALID_SIGNATURE

    outfile.write_bytes(data)
    assert verify(outfile, key_files[level]["other"]) == image.VerifyResult.INVALID_SIGNATURE
    for other_level in LEVELS:
        if other_level != level:
            assert verify(outfile, key_files[other_level]["pub"]) in (
                image.VerifyResult.INVALID_SIGNATURE,
                image.VerifyResult.KEY_MISMATCH,
            )
    assert verify(outfile, key_files[level]["pub"]) == image.VerifyResult.OK


@requires_ml_dsa
@pytest.mark.parametrize("level", LEVELS)
def test_external_signature(level, key_files, tmp_path):
    """An externally made signature (for example by an HSM) can be added."""
    sha = DEFAULT_HASH[level][3:]
    digest_file = tmp_path / "digest.bin"
    result, _ = sign(tmp_path, "--sha", sha, "--vector-to-sign", "digest")
    assert result.exit_code == 0, result.output
    (tmp_path / "out.bin").rename(digest_file)
    digest = digest_file.read_bytes()
    assert len(digest) == {"256": 32, "512": 64}[sha]

    signature = keys.load(key_files[level]["priv"]).key.sign(digest)
    sig_file = tmp_path / "sig.b64"
    sig_file.write_bytes(base64.b64encode(signature))

    result, outfile = sign(
        tmp_path, "--fix-sig", str(sig_file), "--fix-sig-pubkey", str(key_files[level]["pub"])
    )
    assert result.exit_code == 0, result.output
    assert read_tlvs(outfile)["ML_DSA"] == signature
    assert verify(outfile, key_files[level]["pub"]) == image.VerifyResult.OK


@requires_ml_dsa
def test_password_protected_key(tmp_path):
    key_file = tmp_path / "ml-dsa-65.pem"
    keys.MLDSA65.generate().export_private(str(key_file), b"secret")
    assert keys.load(key_file) is None
    assert type(keys.load(key_file, b"secret")) is keys.MLDSA65


@requires_ml_dsa
def test_public_key_operations_fail(key_files, tmp_path):
    pub = keys.load(key_files[44]["pub"])
    with pytest.raises(keys.MLDSAUsageError):
        pub.export_private(str(tmp_path / "priv.pem"))
    with pytest.raises(keys.MLDSAUsageError):
        pub.get_private_bytes(False, "pkcs8")


@requires_ml_dsa
@pytest.mark.parametrize("private_key", [
    pytest.param(der(0x30, der(0x04, bytes(32)) + der(0x04, bytes(4032))), id="seed-and-expanded"),
    pytest.param(der(0x04, bytes(4032)), id="expanded-only"),
])
def test_unsupported_key_format(private_key, tmp_path):
    """Keys in the other RFC 9881 formats get a clear error."""
    key_file = tmp_path / "ml-dsa-65.pem"
    key_file.write_bytes(private_key_pem(65, private_key))
    with pytest.raises(click.UsageError, match="seed-only format"):
        keys.load(key_file)


def test_missing_ml_dsa_support(monkeypatch, tmp_path):
    """Without ML-DSA in cryptography, ML-DSA keys get a clear error."""
    monkeypatch.setattr(keys, "ML_DSA_SUPPORTED", False)
    monkeypatch.setattr(ml_dsa, "ML_DSA_SUPPORTED", False)

    key_file = tmp_path / "ml-dsa-65.pem"
    key_file.write_bytes(private_key_pem(65, b"\x80\x20" + bytes(32)))
    with pytest.raises(click.UsageError, match="cryptography package version 48"):
        keys.load(key_file)

    result = CliRunner().invoke(
        imgtool, ["keygen", "--key", str(tmp_path / "new.pem"), "--type", "ml-dsa-65"]
    )
    assert result.exit_code == 2
    assert "cryptography package version 48" in result.output
    assert not (tmp_path / "new.pem").exists()
