"""Checks a StoreKit 2 transaction the app sends to prove it has a plan.

The App Store signs each transaction as a compact JWS (ES256) and puts its
certificate chain in the header. Only a chain that ends at the Apple root we
ship is trusted, so this needs no call to Apple and no account.

What comes back can't identify anyone: the subscription is named by an HMAC
under a key made when the process starts, good only for counting requests.
Error messages say which check failed and never quote the token.
"""
import base64, datetime, hashlib, hmac, json, re, secrets, time

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

MAX_JWS_BYTES = 16 * 1024
# Apple's markers for the App Store receipt signing leaf and its WWDR issuer.
# Without them, any certificate Apple issues (a developer's, say) would do.
LEAF_OID = x509.ObjectIdentifier("1.2.840.113635.100.6.11.1")
INTERMEDIATE_OID = x509.ObjectIdentifier("1.2.840.113635.100.6.2.1")
BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
_salt = secrets.token_bytes(32)


class JWSError(ValueError):
    """The transaction isn't one to trust."""


def _require(ok, reason):
    if not ok:
        raise JWSError(reason)


def _b64url(text):
    # The decoder skips characters it doesn't know, so check them first.
    _require(BASE64URL.fullmatch(text), "bad base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _json_object(raw):
    value = json.loads(raw)
    _require(isinstance(value, dict), "not a JSON object")
    return value


def _validity(cert):
    """The dates in UTC. cryptography before 42 (Ubuntu 24.04 has 41) has
    only the ones without a time zone."""
    if hasattr(cert, "not_valid_before_utc"):
        return cert.not_valid_before_utc, cert.not_valid_after_utc
    utc = datetime.timezone.utc
    return cert.not_valid_before.replace(tzinfo=utc), cert.not_valid_after.replace(tzinfo=utc)


def _has_extension(cert, oid):
    return any(e.oid == oid for e in cert.extensions)


def _signing_key(x5c, root_pem, now, check_apple_oids):
    """The leaf's public key, once the whole chain checks out."""
    _require(isinstance(x5c, list) and len(x5c) == 3 and all(isinstance(c, str) for c in x5c), "x5c isn't 3 certificates")
    leaf_der, inter_der, root_der = (base64.b64decode(c, validate=True) for c in x5c)
    # The root first: nothing else is parsed from a chain that isn't Apple's.
    root = x509.load_pem_x509_certificate(root_pem)
    _require(root_der == root.public_bytes(serialization.Encoding.DER), "unknown root")
    inter = x509.load_der_x509_certificate(inter_der)
    inter.verify_directly_issued_by(root)
    leaf = x509.load_der_x509_certificate(leaf_der)
    leaf.verify_directly_issued_by(inter)

    at = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    for cert, is_ca in ((leaf, False), (inter, True), (root, True)):
        start, end = _validity(cert)
        _require(start <= at <= end, "certificate out of date")
        _require(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is is_ca, "wrong basic constraints")
    if check_apple_oids:
        _require(_has_extension(leaf, LEAF_OID) and _has_extension(inter, INTERMEDIATE_OID), "not an App Store certificate")

    key = leaf.public_key()
    _require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1), "not a P-256 key")
    return key


def _verified_payload(jws, root_pem, now, check_apple_oids):
    _require(isinstance(jws, str) and jws.isascii() and len(jws) <= MAX_JWS_BYTES, "bad token")
    parts = jws.split(".")
    _require(len(parts) == 3, "not a compact JWS")
    header_b64, payload_b64, signature_b64 = parts
    header = _json_object(_b64url(header_b64))
    _require(header.get("alg") == "ES256", "alg isn't ES256")
    _require("crit" not in header, "unknown critical header")
    key = _signing_key(header.get("x5c"), root_pem, now, check_apple_oids)
    # JWS has r and s side by side, 32 bytes each; cryptography wants DER.
    signature = _b64url(signature_b64)
    _require(len(signature) == 64, "bad signature length")
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    key.verify(der, f"{header_b64}.{payload_b64}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    return _json_object(_b64url(payload_b64))


def verify_storekit_transaction_jws(jws, *, root_pem, bundle_id, product_ids, allow_sandbox=False, now=None,
                                    leeway_sec=86400, check_apple_oids=True):
    """Returns {"subscriber", "productId", "environment"} for a transaction
    that gives a plan right now, or raises JWSError. `subscriber` is the same
    for one subscription until the process restarts. `leeway_sec` matches
    PlanRule.leeway in the app. Only tests turn check_apple_oids off."""
    now = time.time() if now is None else now
    try:
        payload = _verified_payload(jws, root_pem, now, check_apple_oids)
    except JWSError:
        raise
    except InvalidSignature:
        raise JWSError("bad signature") from None
    # What the parsers raise for malformed input. Anything else is a bug here
    # and should surface as one instead of as a refusal.
    except (ValueError, TypeError, RecursionError, UnsupportedAlgorithm, x509.ExtensionNotFound, x509.DuplicateExtension) as e:
        raise JWSError(f"malformed: {type(e).__name__}") from None

    _require(payload.get("bundleId") == bundle_id, "another app")
    product = payload.get("productId")
    _require(isinstance(product, str) and product in product_ids, "not a plan")
    _require(payload.get("revocationDate") is None, "revoked")
    expires = payload.get("expiresDate")  # milliseconds; the lifetime plan has none
    if expires is not None:
        _require(type(expires) in (int, float), "bad expiresDate")
        _require(expires / 1000 + leeway_sec >= now, "expired")
    environment = payload.get("environment")
    _require(environment == "Production" or (allow_sandbox and environment == "Sandbox"), "wrong environment")
    transaction = payload.get("originalTransactionId")
    _require(isinstance(transaction, str) and transaction, "no originalTransactionId")
    subscriber = hmac.new(_salt, f"{environment}:{transaction}".encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return {"subscriber": subscriber, "productId": product, "environment": environment}
