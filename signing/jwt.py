"""RS256 App JWT: minted with the maintained `cryptography` library (no custom RSA), short-lived, verified on the way out.
Keys are held only in memory by the caller; nothing here logs, prints, writes or persists a key or token. Errors are fixed
codes that never include key or token material."""
from __future__ import annotations

import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PINNED_CRYPTOGRAPHY = "51.0.1"
MIN_KEY_BITS = 2048
MAX_TTL = 540          # seconds; GitHub accepts at most 10 minutes between iat and exp
BACKDATE = 60          # iat is backdated for clock skew
MAX_LIFETIME = 600


class SigningError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (ValueError, TypeError):
        raise SigningError("JWT_MALFORMED") from None


def load_private_key(pem):
    """PEM bytes -> RSA private key. Rejects encrypted, non-RSA and short keys."""
    if not isinstance(pem, (bytes, bytearray)) or not pem:
        raise SigningError("KEY_MALFORMED") from None
    try:
        key = serialization.load_pem_private_key(bytes(pem), password=None)
    except Exception:  # noqa: BLE001  (TypeError for encrypted, ValueError for junk; never echo the cause)
        raise SigningError("KEY_MALFORMED_OR_ENCRYPTED") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise SigningError("KEY_NOT_RSA") from None
    if key.key_size < MIN_KEY_BITS:
        raise SigningError("KEY_TOO_SHORT") from None
    return key


def public_fingerprint(pem):
    pub = load_private_key(pem).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashes.Hash(hashes.SHA256())
    h.update(pub)
    return h.finalize().hex()


def mint_app_jwt(pem, app_id, now, ttl=MAX_TTL):
    if not (isinstance(app_id, int) and not isinstance(app_id, bool) and app_id > 0):
        raise SigningError("APP_ID_INVALID") from None
    if not (isinstance(now, int) and not isinstance(now, bool) and now > 0):
        raise SigningError("CLOCK_INVALID") from None
    if not (isinstance(ttl, int) and not isinstance(ttl, bool) and 1 <= ttl <= MAX_TTL):
        raise SigningError("TTL_OUT_OF_BOUNDS") from None
    key = load_private_key(pem)
    head = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64(json.dumps({"iat": now - BACKDATE, "exp": now + ttl, "iss": str(app_id)}, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode()
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{body}.{_b64(sig)}"


def verify_app_jwt(token, public_pem_of_key, expect_app_id, now):
    """Verify signature, algorithm, issuer, expiry and lifetime. `public_pem_of_key` is the private-key PEM or a public PEM."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise SigningError("JWT_MALFORMED") from None
    h, b, s = token.split(".")
    try:
        header, claims = json.loads(_unb64(h)), json.loads(_unb64(b))
    except ValueError:
        raise SigningError("JWT_MALFORMED") from None
    if header != {"alg": "RS256", "typ": "JWT"}:
        raise SigningError("JWT_ALG") from None
    try:
        pub = serialization.load_pem_public_key(public_pem_of_key)
    except Exception:  # noqa: BLE001
        pub = load_private_key(public_pem_of_key).public_key()
    try:
        pub.verify(_unb64(s), f"{h}.{b}".encode(), padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise SigningError("JWT_SIGNATURE") from None
    if not isinstance(claims, dict) or set(claims) != {"iat", "exp", "iss"}:
        raise SigningError("JWT_CLAIMS") from None
    if claims["iss"] != str(expect_app_id):
        raise SigningError("JWT_WRONG_IDENTITY") from None
    if not all(isinstance(claims[k], int) and not isinstance(claims[k], bool) for k in ("iat", "exp")):
        raise SigningError("JWT_CLAIMS") from None
    if claims["exp"] <= now:
        raise SigningError("JWT_EXPIRED") from None
    if claims["iat"] > now + 5 or claims["exp"] - claims["iat"] > MAX_LIFETIME:
        raise SigningError("JWT_LIFETIME") from None
    return claims


def environment_ok():
    """True only when the installed library is exactly the pinned version (used by the pinned-environment acceptance test)."""
    import cryptography
    return cryptography.__version__ == PINNED_CRYPTOGRAPHY
