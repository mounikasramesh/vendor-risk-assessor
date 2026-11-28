"""Users and roles, encrypted storage, and a tamper-evident audit log."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from werkzeug.security import check_password_hash, generate_password_hash

from .models import Assessment, utcnow

log = logging.getLogger(__name__)

# --------------------------------------------------------------------------
# Users and roles
# --------------------------------------------------------------------------
# analyst  : creates assessments and submits them for review
# reviewer : dispositions findings, approves and publishes (cannot approve own work)
# admin    : everything, plus the audit log
# viewer   : read-only access to PUBLISHED reports only (need-to-know)

ROLE_PERMS = {
    "analyst": {"create", "submit", "view_drafts"},
    "reviewer": {"review", "approve", "publish", "view_drafts", "view_audit"},
    "admin": {"create", "submit", "review", "approve", "publish", "view_drafts", "view_audit"},
    "viewer": set(),
}


@dataclass(frozen=True)
class User:
    username: str
    role: str
    display_name: str

    def can(self, perm: str) -> bool:
        return perm in ROLE_PERMS.get(self.role, set())


class UserDirectory:
    """Demo user store. Replace with SSO/OIDC in a real deployment."""

    def __init__(self, users: dict[str, tuple[str, str, str]]):
        # username -> (role, display_name, password_hash)
        self._users = users

    @classmethod
    def demo(cls, password: Optional[str] = None) -> "UserDirectory":
        pw = password or os.environ.get("VG_DEMO_PASSWORD", "demo")
        h = generate_password_hash(pw)
        return cls({
            "alice": ("analyst", "Alice Analyst", h),
            "bob": ("reviewer", "Bob Reviewer", h),
            "carol": ("admin", "Carol Admin", h),
            "dave": ("viewer", "Dave Viewer", h),
        })

    def authenticate(self, username: str, password: str) -> Optional[User]:
        rec = self._users.get(username)
        if not rec or not check_password_hash(rec[2], password):
            return None
        return User(username, rec[0], rec[1])

    def get(self, username: str) -> Optional[User]:
        rec = self._users.get(username)
        return User(username, rec[0], rec[1]) if rec else None


# --------------------------------------------------------------------------
# Encrypted assessment store
# --------------------------------------------------------------------------

_MAGIC = b"VG1"


def _load_or_create_key(data_dir: Path) -> bytes:
    env = os.environ.get("VG_DATA_KEY")
    if env:
        key = base64.urlsafe_b64decode(env)
        if len(key) != 32:
            raise ValueError("VG_DATA_KEY must be 32 bytes, url-safe base64 encoded")
        return key
    key_file = data_dir / ".vg_data.key"
    if key_file.exists():
        return base64.urlsafe_b64decode(key_file.read_bytes().strip())
    key = AESGCM.generate_key(bit_length=256)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(base64.urlsafe_b64encode(key))
    log.warning("Generated a local data key at %s. In production, supply VG_DATA_KEY from a secrets manager/KMS.", key_file)
    return key


class EncryptedStore:
    """Assessments are encrypted at rest with AES-256-GCM.

    The record ID is bound in as associated data, so a ciphertext copied over
    another record's file fails authentication instead of loading silently.
    """

    def __init__(self, data_dir: str | Path):
        self.dir = Path(data_dir)
        (self.dir / "assessments").mkdir(parents=True, exist_ok=True)
        (self.dir / "published").mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self._aead = AESGCM(_load_or_create_key(self.dir))
        self._lock = threading.Lock()

    def _encrypt(self, plaintext: bytes, aad: str) -> bytes:
        nonce = os.urandom(12)
        return _MAGIC + nonce + self._aead.encrypt(nonce, plaintext, aad.encode())

    def _decrypt(self, blob: bytes, aad: str) -> bytes:
        if not blob.startswith(_MAGIC):
            raise InvalidTag()
        nonce, ct = blob[3:15], blob[15:]
        return self._aead.decrypt(nonce, ct, aad.encode())

    def _path(self, aid: str) -> Path:
        if not aid.isalnum():
            raise ValueError("invalid assessment id")
        return self.dir / "assessments" / f"{aid}.enc"

    def save(self, a: Assessment) -> None:
        blob = self._encrypt(a.model_dump_json().encode(), a.id)
        p = self._path(a.id)
        with self._lock:
            tmp = p.with_suffix(".tmp")
            tmp.write_bytes(blob)
            os.replace(tmp, p)

    def load(self, aid: str) -> Optional[Assessment]:
        p = self._path(aid)
        if not p.exists():
            return None
        try:
            return Assessment.model_validate_json(self._decrypt(p.read_bytes(), aid))
        except InvalidTag:
            log.error("Could not decrypt %s (wrong key or tampered file)", p.name)
            return None

    def all(self) -> Iterator[Assessment]:
        for p in sorted((self.dir / "assessments").glob("*.enc")):
            a = self.load(p.stem)
            if a:
                yield a

    def save_published_snapshot(self, a: Assessment, snapshot: dict) -> Path:
        name = f"{a.id}-r{a.revision}"
        p = self.dir / "published" / f"{name}.enc"
        if p.exists():
            raise FileExistsError("published snapshots are immutable")
        p.write_bytes(self._encrypt(json.dumps(snapshot, sort_keys=True).encode(), name))
        return p

    def load_published_snapshot(self, aid: str, revision: int) -> Optional[dict]:
        name = f"{aid}-r{revision}"
        p = self.dir / "published" / f"{name}.enc"
        if not aid.isalnum() or not p.exists():
            return None
        return json.loads(self._decrypt(p.read_bytes(), name))


# --------------------------------------------------------------------------
# Hash-chained audit log
# --------------------------------------------------------------------------

def canonical_hash(obj: dict) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    """Append-only JSONL log. Each entry includes the hash of the previous one,
    so editing or deleting any line breaks the chain and is detected by verify().
    Entries hold IDs and actions only, never questionnaire content."""

    GENESIS = "0" * 64

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self._lock = threading.Lock()

    def _last(self) -> tuple[int, str]:
        last_line = None
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line
        if not last_line:
            return 0, self.GENESIS
        e = json.loads(last_line)
        return e["seq"], e["hash"]

    def record(self, actor: str, action: str, assessment_id: Optional[str] = None, detail: str = "") -> dict:
        with self._lock:
            seq, prev = self._last()
            entry = {"seq": seq + 1, "ts": utcnow(), "actor": actor, "action": action,
                     "assessment_id": assessment_id, "detail": detail[:500], "prev_hash": prev}
            entry["hash"] = canonical_hash(entry)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            return entry

    def entries(self) -> list[dict]:
        with self.path.open(encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def verify(self) -> tuple[bool, Optional[int]]:
        prev = self.GENESIS
        for i, e in enumerate(self.entries(), 1):
            body = {k: v for k, v in e.items() if k != "hash"}
            if e.get("seq") != i or e.get("prev_hash") != prev or canonical_hash(body) != e.get("hash"):
                return False, i
            prev = e["hash"]
        return True, None


def new_secret_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()
