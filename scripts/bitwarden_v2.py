#!/usr/bin/env python3
"""Independent encoder for Bitwarden account encryption V2 fixtures.

Written from RFC 9052 and https://c2sp.org/XAES-256-GCM with a generic CBOR
library, so that it shares no code with the Rust decoder it checks. Run it to
rewrite the synthetic vectors used by the unit tests:

    python3 scripts/bitwarden_v2.py > crates/bweso-bitwarden/src/testdata/v2-vectors.json
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import secrets
from typing import Any, Callable

import cbor2
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.cmac import CMAC

A256GCM, XAES256GCM = 3, -70010
TEXT = "application/x.bitwarden.utf8-padded"
STRUCTURE = "application/x.bitwarden.cbor-padded"
KEY = "application/x.bitwarden.legacy-key"
COSE_KEY = 101
VAULT_ITEM = {-80002: 2, -80001: 1}

Random = Callable[[int], bytes]


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def pad(value: bytes, minimum: int) -> bytes:
    count = max(minimum - len(value), 1)
    return value + bytes([count]) * count


def encrypt_v1(key: bytes, value: bytes | str, random: Random = secrets.token_bytes) -> str:
    """Bitwarden type-2 encrypted string: AES-256-CBC, then HMAC-SHA256."""
    plain = value.encode() if isinstance(value, str) else value
    iv = random(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plain) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    data = encryptor.update(padded) + encryptor.finalize()
    return "2." + "|".join(map(b64, (iv, data, hmac.digest(key[32:], iv + data, "sha256"))))


def xaes_key(key: bytes, nonce: bytes) -> bytes:
    derived = b""
    for counter in (1, 2):
        mac = CMAC(algorithms.AES(key))
        mac.update(bytes([0, counter]) + b"X\0" + nonce[:12])
        derived += mac.finalize()
    return derived


@dataclass
class Key:
    algorithm: int = XAES256GCM
    random: Random = secrets.token_bytes
    id: bytes = field(init=False)
    secret: bytes = field(init=False)

    def __post_init__(self) -> None:
        self.id, self.secret = self.random(16), self.random(32)

    def cose(self) -> bytes:
        return cbor2.dumps({1: 4, 2: self.id, 3: self.algorithm, 4: [3, 4, 5, 6], -1: self.secret})

    def padded(self) -> bytes:
        """The encoding that tells a V2 key from a 64-byte V1 key by its length."""
        return pad(self.cose(), 65)

    def message(self, content_type: str | int, plain: bytes, headers: dict[int, Any] | None = None) -> bytes:
        protected = cbor2.dumps({1: self.algorithm, 3: content_type, 4: self.id, **(headers or {})})
        nonce = self.random(12 if self.algorithm == A256GCM else 24)
        key = self.secret if self.algorithm == A256GCM else xaes_key(self.secret, nonce)
        aad = cbor2.dumps(["Encrypt0", protected, b""])
        return cbor2.dumps([protected, {5: nonce}, AESGCM(key).encrypt(nonce[-12:], plain, aad)])

    def text(self, value: str) -> str:
        return "7." + b64(self.message(TEXT, pad(value.encode(), 32)))

    def wrap(self, key: bytes | Key) -> str:
        """Wrap a 64-byte V1 key or a V2 key."""
        if isinstance(key, Key):
            return "7." + b64(self.message(COSE_KEY, key.cose()))
        return "7." + b64(self.message(KEY, key))


def seal(wrap: Callable[[Key], str], content: dict[str, Any], random: Random = secrets.token_bytes,
         headers: dict[int, Any] | None = None, version: str = "1", format_version: int | None = 1) -> str:
    """The `data` property of an item sealed as a whole."""
    key = Key(A256GCM, random)
    plain = pad(cbor2.dumps({"version": version, "content": content}), 64)
    envelope = key.message(STRUCTURE, plain, VAULT_ITEM if headers is None else headers)
    return json.dumps({"format_version": format_version, "wrapped_cek": wrap(key), "envelope": b64(envelope)})


def login(name: str, username: str, password: str, notes: str | None = None,
          fields: dict[str, str] | None = None) -> dict[str, Any]:
    return {"name": name, "notes": notes, "typeData": {
        "type": "login", "username": username, "password": password, "passwordRevisionDate": None,
        "uris": [{"uri": "https://example.test", "match": None}], "totp": None,
        "autofillOnPageLoad": None, "httpAuthenticationEnabled": False},
        "fields": [{"name": key, "value": value, "type": 1, "linkedId": None}
                   for key, value in (fields or {}).items()]}


def vectors() -> dict[str, Any]:
    state = hashlib.shake_256(b"synthetic bweso V2 vectors")
    offset = 0

    def random(count: int) -> bytes:
        nonlocal offset
        offset += count
        return state.digest(offset)[-count:]

    email, password, iterations = "v2@example.test", "synthetic V2 password", 5000
    master = hashlib.pbkdf2_hmac("sha256", password.encode(), email.encode(), iterations)
    stretched = b"".join(hmac.digest(master, info + b"\x01", "sha256") for info in (b"enc", b"mac"))
    user, item_key = Key(random=random), random(64)

    def by_item(key: Key) -> str:
        return encrypt_v1(item_key, key.padded(), random)

    content = login("app/sealed", "app", "sealed password", "café 🌱\nsecond line", {"API_KEY": "sealed field"})

    def item(data: str | None, **values: Any) -> dict[str, Any]:
        return {"id": "synthetic", "type": 1, "key": None, "name": None, "notes": None, "fields": None,
                "login": None, "data": data, **values}

    def sealed(**options: Any) -> dict[str, Any]:
        return item(seal(by_item, content, random, **options), key=user.wrap(item_key))

    def altered(change: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        result = sealed()
        data = json.loads(result["data"])
        change(data)
        return {**result, "data": json.dumps(data)}

    def swap_algorithm(data: dict[str, Any]) -> None:
        protected, unprotected, ciphertext = cbor2.loads(base64.b64decode(data["envelope"]))
        header = {**cbor2.loads(protected), 1: XAES256GCM}
        data["envelope"] = b64(cbor2.dumps([cbor2.dumps(header), unprotected, ciphertext]))

    def damage(data: dict[str, Any]) -> None:
        raw = bytearray(base64.b64decode(data["envelope"]))
        raw[-1] ^= 1
        data["envelope"] = b64(bytes(raw))

    def append(data: dict[str, Any]) -> None:
        data["envelope"] = b64(base64.b64decode(data["envelope"]) + b"\0")

    ssh = {"name": "app/ssh", "notes": None, "typeData": {
        "type": "sshKey", "privateKey": "synthetic private", "publicKey": "synthetic public",
        "fingerprint": "synthetic fingerprint"}}
    identity = {"name": "person", "notes": "identity note", "typeData": {
        "type": "identity", "username": "not a login", "firstName": "Synthetic"}}
    return {
        "email": email, "password": password, "iterations": iterations,
        "wrappedUserKey": encrypt_v1(stretched, user.padded(), random),
        "sealedLogin": sealed(),
        "sealedSshKey": item(seal(user.wrap, ssh, random), type=5),
        "sealedIdentity": item(seal(user.wrap, identity, random), type=4),
        "withoutPurpose": sealed(headers={}),
        "fieldEncrypted": item(json.dumps({"Username": "ignored"}), name=user.text("app/fields"), login={
            "username": user.text("app"), "password": user.text("p" * 40), "totp": None}),
        "rejected": {
            "other envelope kind": sealed(headers={**VAULT_ITEM, -80002: 1}),
            "other envelope content": sealed(headers={**VAULT_ITEM, -80001: 9}),
            "critical extension": sealed(headers={**VAULT_ITEM, 2: [99], 99: 1}),
            "unknown format version": sealed(format_version=2),
            "unknown content version": sealed(version="2"),
            "incomplete container": item(json.dumps({"format_version": 1})),
            "changed algorithm": altered(swap_algorithm),
            "damaged ciphertext": altered(damage),
            "trailing bytes": altered(append),
            "key of another account": {**sealed(), "key": Key(random=random).wrap(item_key)},
            "text used as a key": {**sealed(), "key": user.text("k" * 64)},
            "key used as text": item(None, name=user.wrap(item_key)),
            "V1 string under a V2 key": item(None, name=encrypt_v1(item_key, "name", random)),
            "bad padding": item(None, name="7." + b64(user.message(TEXT, b"name\2\3"))),
            "missing format version": sealed(format_version=None),
        },
    }


if __name__ == "__main__":
    print(json.dumps(vectors(), indent=2, ensure_ascii=False))
