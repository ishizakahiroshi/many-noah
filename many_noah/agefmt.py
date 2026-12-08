"""age v1 files for X25519 recipients (https://age-encryption.org/v1).

Host snapshots use this standard format so that an operator can still open a
generation with any conforming age implementation if Many Noah is unavailable.
A sealing host needs only the recipient's public key. The identity that opens
generations stays with the owner and is never deployed to a worker.
"""
import base64
import hmac
import os
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION_LINE = b"age-encryption.org/v1"
X25519_LABEL = b"age-encryption.org/v1/X25519"
CHUNK = 64 * 1024
TAG = 16
MAX_HEADER = 64 * 1024
MAX_STANZAS = 64
_B64 = re.compile(rb"[A-Za-z0-9+/]*")
_ARG = re.compile(rb"[\x21-\x7e]+")
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


class AgeError(ValueError):
    """Malformed, unauthenticated or unopenable age data."""


# Bech32 (BIP 173) without the 90 character limit, as used by age.
def _polymod(values):
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    check = 1
    for value in values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            if (top >> i) & 1:
                check ^= generator[i]
    return check


def _expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convert(data, source, target, pad):
    acc = bits = 0
    out = []
    for value in data:
        acc = (acc << source) | value
        bits += source
        while bits >= target:
            bits -= target
            out.append((acc >> bits) & ((1 << target) - 1))
    if pad:
        if bits:
            out.append((acc << (target - bits)) & ((1 << target) - 1))
    elif bits >= source or (acc << (target - bits)) & ((1 << target) - 1):
        raise AgeError("invalid bech32 padding")
    return out


def bech32_encode(hrp, data):
    values = _convert(data, 8, 5, True)
    check = _polymod(_expand(hrp) + values + [0] * 6) ^ 1
    return hrp + "1" + "".join(_CHARSET[v] for v in values + [(check >> 5 * (5 - i)) & 31 for i in range(6)])


def bech32_decode(text):
    if not isinstance(text, str) or text.lower() != text and text.upper() != text:
        raise AgeError("mixed-case bech32")
    lowered = text.lower()
    split = lowered.rfind("1")
    if split < 1 or len(lowered) - split < 7 or any(ord(c) < 33 or ord(c) > 126 for c in lowered):
        raise AgeError("invalid bech32")
    hrp = lowered[:split]
    try:
        values = [_CHARSET.index(c) for c in lowered[split + 1:]]
    except ValueError:
        raise AgeError("invalid bech32 character") from None
    if _polymod(_expand(hrp) + values) != 1:
        raise AgeError("bech32 checksum mismatch")
    return hrp, bytes(_convert(values[:-6], 5, 8, False))


def _b64encode(data):
    return base64.b64encode(data).rstrip(b"=")


def _b64decode(line):
    if not _B64.fullmatch(line) or len(line) % 4 == 1:
        raise AgeError("invalid base64")
    data = base64.b64decode(line + b"=" * (-len(line) % 4), validate=True)
    if _b64encode(data) != line:
        raise AgeError("non-canonical base64")
    return data


def _hkdf(ikm, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def generate_identity():
    """Return (identity string, recipient string) for a new X25519 key."""
    private = X25519PrivateKey.generate()
    return identity_string(private), recipient_string(private.public_key())


def identity_string(private):
    return bech32_encode("age-secret-key-", private.private_bytes_raw()).upper()


def recipient_string(public):
    return bech32_encode("age", public.public_bytes_raw())


def parse_recipient(text):
    hrp, data = bech32_decode(text)
    if hrp != "age" or len(data) != 32 or text != text.lower():
        raise AgeError("expected an age X25519 recipient")
    return X25519PublicKey.from_public_bytes(data)


def parse_identities(text):
    """Parse an identity file: one AGE-SECRET-KEY-1 line per key, # comments."""
    keys = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        hrp, data = bech32_decode(line)
        if hrp != "age-secret-key-" or len(data) != 32 or line != line.upper():
            raise AgeError("expected an age X25519 identity")
        keys.append(X25519PrivateKey.from_private_bytes(data))
    if not keys:
        raise AgeError("no identity found")
    return keys


def _shared(private, public_bytes):
    try:
        secret = private.exchange(X25519PublicKey.from_public_bytes(public_bytes))
    except ValueError:
        raise AgeError("invalid X25519 share") from None
    if secret == bytes(32):
        raise AgeError("all-zero X25519 shared secret")
    return secret


def _stanza(recipient, file_key):
    ephemeral = X25519PrivateKey.generate()
    share = ephemeral.public_key().public_bytes_raw()
    public = recipient.public_bytes_raw()
    key = _hkdf(_shared(ephemeral, public), share + public, X25519_LABEL)
    body = ChaCha20Poly1305(key).encrypt(bytes(12), file_key, None)
    return b"-> X25519 " + _b64encode(share) + b"\n" + _b64encode(body) + b"\n"


def _nonce(counter, last):
    if counter >= 1 << 88:
        raise AgeError("payload too long")
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def encrypt_stream(recipients, source, sink):
    """Encrypt a readable binary stream to an age file on a writable stream."""
    if not recipients:
        raise AgeError("at least one recipient is required")
    file_key = os.urandom(16)
    header = VERSION_LINE + b"\n" + b"".join(_stanza(r, file_key) for r in recipients) + b"---"
    mac = hmac.new(_hkdf(file_key, b"", b"header"), header, "sha256").digest()
    sink.write(header + b" " + _b64encode(mac) + b"\n")
    nonce = os.urandom(16)
    sink.write(nonce)
    cipher = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
    counter = 0
    chunk = _read_full(source, CHUNK)
    while True:
        following = _read_full(source, CHUNK) if len(chunk) == CHUNK else b""
        last = not following
        sink.write(cipher.encrypt(_nonce(counter, last), chunk, None))
        if last:
            return
        counter += 1
        chunk = following


def _read_full(stream, size):
    parts = []
    while size:
        part = stream.read(size)
        if not part:
            break
        parts.append(part)
        size -= len(part)
    return b"".join(parts)


def _read_line(stream, budget):
    line = stream.readline(budget[0] + 1)
    budget[0] -= len(line)
    if budget[0] < 0 or not line.endswith(b"\n"):
        raise AgeError("malformed or oversized header")
    return line[:-1]


def _parse_header(stream):
    budget = [MAX_HEADER]
    if _read_line(stream, budget) != VERSION_LINE:
        raise AgeError("not an age v1 file")
    consumed = VERSION_LINE + b"\n"
    stanzas = []
    while True:
        line = _read_line(stream, budget)
        if line.startswith(b"--- "):
            consumed += b"---"
            return stanzas, consumed, _b64decode(line[4:])
        if not line.startswith(b"-> ") or len(stanzas) >= MAX_STANZAS:
            raise AgeError("malformed header")
        args = line[3:].split(b" ")
        if not args or not all(_ARG.fullmatch(a) for a in args):
            raise AgeError("malformed stanza")
        consumed += line + b"\n"
        body = b""
        while True:
            chunk = _read_line(stream, budget)
            consumed += chunk + b"\n"
            if len(chunk) > 64:
                raise AgeError("stanza line too long")
            body += chunk
            if len(chunk) < 64:
                break
        stanzas.append((args, _b64decode(body)))


def _unwrap(stanzas, identities):
    for args, body in stanzas:
        if args[0] != b"X25519":
            continue
        if len(args) != 2:
            raise AgeError("malformed X25519 stanza")
        share = _b64decode(args[1])
        if len(share) != 32 or len(body) != 32:
            raise AgeError("malformed X25519 stanza")
        for identity in identities:
            public = identity.public_key().public_bytes_raw()
            key = _hkdf(_shared(identity, share), share + public, X25519_LABEL)
            try:
                return ChaCha20Poly1305(key).decrypt(bytes(12), body, None)
            except InvalidTag:  # this stanza is for another recipient
                continue
    raise AgeError("no matching identity")


def decrypt_stream(identities, source, sink):
    """Authenticate and decrypt an age file. Output is written chunk by chunk.

    A caller must treat the sink as untrusted until this function returns:
    a truncated or altered file raises after earlier chunks were written.
    """
    stanzas, header, mac = _parse_header(source)
    file_key = _unwrap(stanzas, identities)
    expected = hmac.new(_hkdf(file_key, b"", b"header"), header, "sha256").digest()
    if not hmac.compare_digest(mac, expected):
        raise AgeError("header authentication failed")
    nonce = _read_full(source, 16)
    if len(nonce) != 16:
        raise AgeError("truncated payload nonce")
    cipher = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
    counter = 0
    block = _read_full(source, CHUNK + TAG)
    while True:
        following = _read_full(source, CHUNK + TAG) if len(block) == CHUNK + TAG else b""
        last = not following
        if len(block) < TAG:
            raise AgeError("truncated payload")
        try:
            plain = cipher.decrypt(_nonce(counter, last), block, None)
        except InvalidTag:
            raise AgeError("payload authentication failed") from None
        if last and not plain and counter:
            raise AgeError("empty final chunk")
        sink.write(plain)
        if last:
            return
        counter += 1
        block = following
