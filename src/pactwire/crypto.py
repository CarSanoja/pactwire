"""Audited E2E cryptographic primitives for Pactwire (PyCA cryptography).

Protocol summary (Pactwire v1):
  - Long-term identity & bilateral pact signing: Ed25519 (separate keys per purpose)
  - Ephemeral key agreement (Forward Secrecy): X25519
  - Invite pairing key stretching: Scrypt(n=2^14, r=8, p=1) over >= 110-bit invite code
  - Authenticated handshake & directional transport AEAD: ChaCha20-Poly1305
  - Key derivation & transcript binding: HKDF-SHA256
  - Anti-replay / anti-reordering / anti-reflection: strict directional 64-bit counters in
    both nonce and Associated Data (AAD)
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

PROTOCOL_VERSION = "pactwire-v1"
DIR_INIT_TO_RESP = 1
DIR_RESP_TO_INIT = 2
MAX_FRAME_PLAINTEXT_BYTES = 131072  # 128 KiB hard cap per decrypted frame

_WORDS: tuple[str, ...] = (
    "amber",
    "anchor",
    "anvil",
    "aspen",
    "atlas",
    "aurora",
    "basalt",
    "beacon",
    "birch",
    "bison",
    "canyon",
    "cedar",
    "cipher",
    "cobalt",
    "comet",
    "condor",
    "copper",
    "coral",
    "delta",
    "drift",
    "ember",
    "falcon",
    "fjord",
    "flint",
    "frost",
    "garnet",
    "glacier",
    "granite",
    "harbor",
    "heron",
    "indigo",
    "ivory",
    "jasper",
    "kestrel",
    "lagoon",
    "lantern",
    "linden",
    "lynx",
    "marble",
    "mesa",
    "nebula",
    "nickel",
    "obsidian",
    "onyx",
    "osprey",
    "otter",
    "pebble",
    "phoenix",
    "pine",
    "prism",
    "quartz",
    "raven",
    "redwood",
    "ridge",
    "saffron",
    "sequoia",
    "signal",
    "silver",
    "spruce",
    "summit",
    "tiger",
    "timber",
    "topaz",
    "zephyr",
)

_BASE32_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
_INVITE_RE = re.compile(r"^[0-9]{1,2}-[a-z]{3,12}-[a-z]{3,12}-[a-z0-9]{16,32}$")
_VALID_ROLES = frozenset({"initiator", "responder"})


class CryptoProtocolError(ValueError):
    """Fail-closed cryptographic or protocol state violation."""


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def public_key_fingerprint(raw_pub: bytes) -> str:
    """Return a short 16-hex-char fingerprint of a raw Ed25519 public key."""
    return hashlib.sha256(raw_pub).hexdigest()[:16]


@dataclass(frozen=True)
class IdentityKeypair:
    """Ed25519 keypair for node identity or separate human operator pact signing."""

    private_key: Ed25519PrivateKey
    public_bytes: bytes

    @classmethod
    def generate(cls) -> IdentityKeypair:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return cls(private_key=priv, public_bytes=pub)

    @classmethod
    def from_seed_bytes(cls, seed: bytes) -> IdentityKeypair:
        if len(seed) != 32:
            raise CryptoProtocolError("Ed25519 seed must be exactly 32 bytes.")
        priv = Ed25519PrivateKey.from_private_bytes(seed)
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return cls(private_key=priv, public_bytes=pub)

    @classmethod
    def load_or_create(cls, key_path: Path) -> IdentityKeypair:
        """Load an existing 0600 Ed25519 seed file or generate one atomically."""
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if key_path.exists():
            raw_hex = key_path.read_text("utf-8").strip()
            try:
                seed = bytes.fromhex(raw_hex)
            except ValueError as exc:
                raise CryptoProtocolError(f"Corrupted Ed25519 key file: {key_path}") from exc
            return cls.from_seed_bytes(seed)

        kp = cls.generate()
        seed = kp.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (seed.hex() + "\n").encode("ascii"))
        finally:
            os.close(fd)
        with contextlib.suppress(OSError):
            os.chmod(key_path, 0o600)
        return kp

    @property
    def public_hex(self) -> str:
        return self.public_bytes.hex()

    @property
    def fingerprint(self) -> str:
        return public_key_fingerprint(self.public_bytes)

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)

    def sign_hex(self, message: bytes) -> str:
        return self.sign(message).hex()


def verify_ed25519_signature(public_hex: str, message: bytes, signature_hex: str) -> bool:
    """Verify an Ed25519 signature fail-closed without raising on malformed inputs."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        sig = bytes.fromhex(signature_hex)
        if len(sig) != 64:
            return False
        pub.verify(sig, message)
        return True
    except (ValueError, InvalidSignature):
        return False


def generate_invite_code() -> str:
    """Generate a high-entropy (~116-bit) Magic-Wormhole-style pairing code."""
    channel = secrets.randbelow(90) + 10
    w1 = secrets.choice(_WORDS)
    w2 = secrets.choice(_WORDS)
    secret_part = "".join(secrets.choice(_BASE32_ALPHABET) for _ in range(20))
    return f"{channel}-{w1}-{w2}-{secret_part}"


def validate_invite_code(code: str) -> str:
    """Normalize and validate an invite pairing code (fail-closed)."""
    normalized = code.strip().lower()
    if not _INVITE_RE.match(normalized):
        raise CryptoProtocolError(
            "Invalid invite code format. Expected '<num>-<word>-<word>-<16..32 alnum secret>'."
        )
    return normalized


def derive_mailbox_id(invite_code: str) -> str:
    """Derive an opaque 32-hex-char relay mailbox ID that never reveals the invite code."""
    normalized = validate_invite_code(invite_code)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=b"pactwire-v1-mailbox",
        info=b"mailbox-id",
    )
    return hkdf.derive(normalized.encode("utf-8")).hex()


def derive_pairing_key(invite_code: str, mailbox_id: str) -> bytes:
    """Stretch the invite code with Scrypt into a 32-byte handshake AEAD key."""
    normalized = validate_invite_code(invite_code)
    kdf = Scrypt(
        salt=f"pactwire-v1-pair|{mailbox_id}".encode("ascii"),
        length=32,
        n=2**14,
        r=8,
        p=1,
    )
    return kdf.derive(normalized.encode("utf-8"))


def _handshake_nonce(role: str) -> bytes:
    role_tag = 1 if role == "initiator" else 2
    return struct.pack(">IQ", 0x50574853, role_tag)  # "PWHS" + role_tag


def _handshake_aad(mailbox_id: str, role: str) -> bytes:
    return f"{PROTOCOL_VERSION}|hs|{mailbox_id}|{role}".encode("ascii")


def _handshake_sign_payload(
    role: str,
    mailbox_id: str,
    ephemeral_pub_hex: str,
    manifest_sha256: str,
) -> bytes:
    return (
        f"{PROTOCOL_VERSION}|hs-sig|{role}|{mailbox_id}|{ephemeral_pub_hex}|{manifest_sha256}"
    ).encode("ascii")


def _derive_sas_phrase(sas_bytes: bytes) -> str:
    n = len(_WORDS)
    words = [_WORDS[sas_bytes[i] % n] for i in range(4)]
    return "-".join(words)


@dataclass(frozen=True)
class HandshakeBundle:
    """Opaque AEAD-encrypted handshake message safely relayed via an untrusted blind relay."""

    role: str
    mailbox_id: str
    ciphertext_b64: str

    def to_dict(self) -> dict[str, str]:
        return {
            "role": self.role,
            "mailbox_id": self.mailbox_id,
            "ciphertext_b64": self.ciphertext_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HandshakeBundle:
        role = str(data.get("role", ""))
        mailbox_id = str(data.get("mailbox_id", ""))
        ct = str(data.get("ciphertext_b64", ""))
        if role not in _VALID_ROLES or not mailbox_id or not ct:
            raise CryptoProtocolError("Malformed handshake bundle.")
        return cls(role=role, mailbox_id=mailbox_id, ciphertext_b64=ct)


@dataclass(frozen=True)
class WireEnvelope:
    """Opaque E2E-encrypted transport frame (zero plaintext metadata)."""

    direction: int
    seq: int
    frame_type: str
    ciphertext_b64: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "direction": self.direction,
            "seq": self.seq,
            "frame_type": self.frame_type,
            "ciphertext_b64": self.ciphertext_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WireEnvelope:
        try:
            direction = int(data["direction"])
            seq = int(data["seq"])
            frame_type = str(data["frame_type"])
            ct = str(data["ciphertext_b64"])
        except (KeyError, TypeError, ValueError) as exc:
            raise CryptoProtocolError("Malformed wire envelope.") from exc
        if direction not in {DIR_INIT_TO_RESP, DIR_RESP_TO_INIT} or seq < 1 or not frame_type:
            raise CryptoProtocolError("Invalid wire envelope header fields.")
        return cls(direction=direction, seq=seq, frame_type=frame_type, ciphertext_b64=ct)


class EncryptedChannel:
    """Established forward-secret E2E ChaCha20-Poly1305 session with strict ordering."""

    def __init__(
        self,
        *,
        role: str,
        session_id: str,
        mailbox_id: str,
        transcript_hash: str,
        sas_phrase: str,
        local_identity_pub_hex: str,
        peer_identity_pub_hex: str,
        local_manifest_sha256: str,
        peer_manifest_sha256: str,
        send_key: bytes,
        recv_key: bytes,
    ) -> None:
        if role not in _VALID_ROLES:
            raise CryptoProtocolError(f"Invalid channel role: {role!r}")
        self.role = role
        self.session_id = session_id
        self.mailbox_id = mailbox_id
        self.transcript_hash = transcript_hash
        self.sas_phrase = sas_phrase
        self.local_identity_pub_hex = local_identity_pub_hex
        self.peer_identity_pub_hex = peer_identity_pub_hex
        self.local_manifest_sha256 = local_manifest_sha256
        self.peer_manifest_sha256 = peer_manifest_sha256
        self._send_dir = DIR_INIT_TO_RESP if role == "initiator" else DIR_RESP_TO_INIT
        self._recv_dir = DIR_RESP_TO_INIT if role == "initiator" else DIR_INIT_TO_RESP
        self._send_aead = ChaCha20Poly1305(send_key)
        self._recv_aead = ChaCha20Poly1305(recv_key)
        self._send_seq = 0
        self._expected_recv_seq = 1

    @property
    def peer_fingerprint(self) -> str:
        return public_key_fingerprint(bytes.fromhex(self.peer_identity_pub_hex))

    @property
    def local_fingerprint(self) -> str:
        return public_key_fingerprint(bytes.fromhex(self.local_identity_pub_hex))

    @property
    def send_seq(self) -> int:
        return self._send_seq

    @property
    def expected_recv_seq(self) -> int:
        return self._expected_recv_seq

    def _frame_nonce(self, direction: int, seq: int) -> bytes:
        return struct.pack(">IQ", direction, seq)

    def _frame_aad(self, direction: int, seq: int, frame_type: str) -> bytes:
        return f"{PROTOCOL_VERSION}|{self.session_id}|{direction}|{seq}|{frame_type}".encode(
            "ascii"
        )

    def encrypt_frame(self, frame_type: str, payload: dict[str, Any]) -> WireEnvelope:
        """Encrypt a JSON payload with a strictly monotonic directional ChaCha20-Poly1305 nonce."""
        if not frame_type.isascii() or not frame_type:
            raise CryptoProtocolError("frame_type must be non-empty ASCII.")
        plaintext = canonical_json_bytes(payload)
        if len(plaintext) > MAX_FRAME_PLAINTEXT_BYTES:
            raise CryptoProtocolError(f"Plaintext frame exceeds {MAX_FRAME_PLAINTEXT_BYTES} bytes.")
        next_seq = self._send_seq + 1
        nonce = self._frame_nonce(self._send_dir, next_seq)
        aad = self._frame_aad(self._send_dir, next_seq, frame_type)
        ct = self._send_aead.encrypt(nonce, plaintext, aad)
        self._send_seq = next_seq
        return WireEnvelope(
            direction=self._send_dir,
            seq=next_seq,
            frame_type=frame_type,
            ciphertext_b64=base64.b64encode(ct).decode("ascii"),
        )

    def decrypt_frame(self, envelope: WireEnvelope) -> dict[str, Any]:
        """Verify direction, exact sequence, and Poly1305 MAC before returning plaintext."""
        if envelope.direction != self._recv_dir:
            raise CryptoProtocolError(
                f"Reflection/direction mismatch: expected {self._recv_dir}, "
                f"got {envelope.direction}."
            )
        if envelope.seq != self._expected_recv_seq:
            raise CryptoProtocolError(
                f"Replay or out-of-order frame detected: expected seq={self._expected_recv_seq}, "
                f"got seq={envelope.seq}."
            )
        try:
            ct = base64.b64decode(envelope.ciphertext_b64.encode("ascii"), validate=True)
        except ValueError as exc:
            raise CryptoProtocolError("Malformed base64 ciphertext.") from exc
        nonce = self._frame_nonce(self._recv_dir, envelope.seq)
        aad = self._frame_aad(self._recv_dir, envelope.seq, envelope.frame_type)
        try:
            pt = self._recv_aead.decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise CryptoProtocolError(
                "AEAD authentication failed: ciphertext or header tampered."
            ) from exc
        if len(pt) > MAX_FRAME_PLAINTEXT_BYTES:
            raise CryptoProtocolError("Decrypted frame exceeds size limit.")
        try:
            decoded = json.loads(pt.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CryptoProtocolError("Decrypted payload is not valid JSON.") from exc
        if not isinstance(decoded, dict):
            raise CryptoProtocolError("Decrypted frame payload must be a JSON object.")
        self._expected_recv_seq += 1
        return decoded


class HandshakePeer:
    """Single-use forward-secret X25519 + Ed25519 + Scrypt-AEAD handshake state machine."""

    def __init__(
        self,
        *,
        role: str,
        invite_code: str,
        identity: IdentityKeypair,
        manifest_sha256: str,
    ) -> None:
        if role not in _VALID_ROLES:
            raise CryptoProtocolError(f"Invalid role: {role!r}")
        if not re.match(r"^[0-9a-f]{64}$", manifest_sha256):
            raise CryptoProtocolError("manifest_sha256 must be a 64-char lowercase SHA-256 hex.")
        self.role = role
        self.mailbox_id = derive_mailbox_id(invite_code)
        self._pairing_key = derive_pairing_key(invite_code, self.mailbox_id)
        self._identity = identity
        self.manifest_sha256 = manifest_sha256
        self._eph_priv: X25519PrivateKey | None = X25519PrivateKey.generate()
        self._eph_pub_bytes = self._eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self._completed = False

    def create_bundle(self) -> HandshakeBundle:
        """Emit our authenticated, pairing-key-encrypted handshake bundle."""
        if self._completed or self._eph_priv is None:
            raise CryptoProtocolError("Handshake already finalized; ephemeral key destroyed.")
        eph_hex = self._eph_pub_bytes.hex()
        sig_payload = _handshake_sign_payload(
            role=self.role,
            mailbox_id=self.mailbox_id,
            ephemeral_pub_hex=eph_hex,
            manifest_sha256=self.manifest_sha256,
        )
        inner = {
            "role": self.role,
            "identity_pub_hex": self._identity.public_hex,
            "ephemeral_pub_hex": eph_hex,
            "manifest_sha256": self.manifest_sha256,
            "signature_hex": self._identity.sign_hex(sig_payload),
        }
        aead = ChaCha20Poly1305(self._pairing_key)
        ct = aead.encrypt(
            _handshake_nonce(self.role),
            canonical_json_bytes(inner),
            _handshake_aad(self.mailbox_id, self.role),
        )
        return HandshakeBundle(
            role=self.role,
            mailbox_id=self.mailbox_id,
            ciphertext_b64=base64.b64encode(ct).decode("ascii"),
        )

    def complete(self, peer_bundle: HandshakeBundle) -> EncryptedChannel:
        """Verify peer bundle, derive directional session keys, and destroy ephemeral key."""
        if self._completed or self._eph_priv is None:
            raise CryptoProtocolError("Handshake already completed.")
        expected_peer_role = "responder" if self.role == "initiator" else "initiator"
        if peer_bundle.role != expected_peer_role:
            raise CryptoProtocolError(
                f"Handshake role reflection detected: expected {expected_peer_role}, "
                f"got {peer_bundle.role}."
            )
        if not hmac.compare_digest(peer_bundle.mailbox_id, self.mailbox_id):
            raise CryptoProtocolError("Handshake mailbox_id mismatch.")

        try:
            ct = base64.b64decode(peer_bundle.ciphertext_b64.encode("ascii"), validate=True)
        except ValueError as exc:
            raise CryptoProtocolError("Malformed base64 handshake ciphertext.") from exc

        aead = ChaCha20Poly1305(self._pairing_key)
        try:
            pt = aead.decrypt(
                _handshake_nonce(expected_peer_role),
                ct,
                _handshake_aad(self.mailbox_id, expected_peer_role),
            )
        except InvalidTag as exc:
            raise CryptoProtocolError(
                "Handshake AEAD authentication failed: wrong invite code or active MITM."
            ) from exc

        try:
            inner = json.loads(pt.decode("utf-8"))
            peer_role = str(inner["role"])
            peer_id_hex = str(inner["identity_pub_hex"])
            peer_eph_hex = str(inner["ephemeral_pub_hex"])
            peer_manifest_sha = str(inner["manifest_sha256"])
            peer_sig_hex = str(inner["signature_hex"])
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise CryptoProtocolError("Malformed decrypted handshake payload.") from exc

        if peer_role != expected_peer_role:
            raise CryptoProtocolError("Inner handshake role mismatch.")
        if not re.match(r"^[0-9a-f]{64}$", peer_manifest_sha):
            raise CryptoProtocolError("Peer manifest_sha256 is malformed.")

        sig_payload = _handshake_sign_payload(
            role=peer_role,
            mailbox_id=self.mailbox_id,
            ephemeral_pub_hex=peer_eph_hex,
            manifest_sha256=peer_manifest_sha,
        )
        if not verify_ed25519_signature(peer_id_hex, sig_payload, peer_sig_hex):
            raise CryptoProtocolError("Peer Ed25519 handshake signature verification failed.")

        try:
            peer_eph_bytes = bytes.fromhex(peer_eph_hex)
            peer_eph_pub = X25519PublicKey.from_public_bytes(peer_eph_bytes)
            dh_shared = self._eph_priv.exchange(peer_eph_pub)
        except ValueError as exc:
            raise CryptoProtocolError("Invalid peer X25519 ephemeral key.") from exc

        if len(dh_shared) != 32 or dh_shared == b"\x00" * 32:
            raise CryptoProtocolError("Weak X25519 shared secret rejected.")

        if self.role == "initiator":
            init_eph, resp_eph = self._eph_pub_bytes, peer_eph_bytes
            init_id, resp_id = self._identity.public_hex, peer_id_hex
            init_man, resp_man = self.manifest_sha256, peer_manifest_sha
        else:
            init_eph, resp_eph = peer_eph_bytes, self._eph_pub_bytes
            init_id, resp_id = peer_id_hex, self._identity.public_hex
            init_man, resp_man = peer_manifest_sha, self.manifest_sha256

        transcript_raw = (
            f"{PROTOCOL_VERSION}|tx|{self.mailbox_id}|{init_eph.hex()}|{resp_eph.hex()}|"
            f"{init_id}|{resp_id}|{init_man}|{resp_man}"
        ).encode("ascii")
        transcript_hash = sha256_hex(transcript_raw)

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=96,
            salt=bytes.fromhex(transcript_hash),
            info=b"pactwire-v1-session-keys",
        )
        key_material = hkdf.derive(dh_shared + self._pairing_key)
        k_init_to_resp = key_material[0:32]
        k_resp_to_init = key_material[32:64]
        sas_bytes = key_material[64:96]

        # Destroy ephemeral private key immediately after key derivation (Forward Secrecy).
        self._eph_priv = None
        self._completed = True

        send_key = k_init_to_resp if self.role == "initiator" else k_resp_to_init
        recv_key = k_resp_to_init if self.role == "initiator" else k_init_to_resp

        return EncryptedChannel(
            role=self.role,
            session_id=transcript_hash[:16],
            mailbox_id=self.mailbox_id,
            transcript_hash=transcript_hash,
            sas_phrase=_derive_sas_phrase(sas_bytes),
            local_identity_pub_hex=self._identity.public_hex,
            peer_identity_pub_hex=peer_id_hex,
            local_manifest_sha256=self.manifest_sha256,
            peer_manifest_sha256=peer_manifest_sha,
            send_key=send_key,
            recv_key=recv_key,
        )
