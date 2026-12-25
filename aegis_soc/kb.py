"""Knowledge base and retrieval (the 'RAG' layer).

* A curated ATT&CK/ATLAS subset is indexed with TF-IDF (pure Python).
* Agents retrieve techniques with their *citation* (technique ID + KB entry),
  so every mapping is grounded in the KB rather than generated from memory.
* Integrity: SHA-256 digests of KB and policy files are pinned in
  kb_manifest.json, and the manifest is SIGNED (RSA-2048, see trust.py).
  A wrong digest or an invalid signature marks the KB as compromised and the
  risk engine removes all AI execution (Level 3, recommend only). Because the
  signing key is kept outside the project folder, an attacker who edits
  policy.json cannot produce a valid manifest for the change.
"""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from pathlib import Path

from . import trust
from .runtime import load_json, save_json

PINNED_FILES = ["attack_kb.json", "policy.json", "assets.json", "sources.json", "kev_snapshot.json"]
TOKEN = re.compile(r"[a-z0-9]+")
STOP = set("the a an of to and or in on for with by from is was be as at this that it its any no not".split())


def tokenize(text: str) -> list[str]:
    return [t for t in TOKEN.findall(text.lower()) if t not in STOP and len(t) > 1]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def file_digests(data_dir: Path) -> dict:
    data_dir = Path(data_dir)
    return {name: sha256_file(data_dir / name) for name in PINNED_FILES}


def build_manifest(data_dir: Path, private_key: dict, signed_by: str = "") -> dict:
    """Re-pin and SIGN the digests. Needs the private key, so only the key
    holder (in production: the release pipeline via Key Vault) can do it."""
    files = file_digests(data_dir)
    manifest = {
        "files": files,
        "algorithm": "RSA-2048 PKCS#1 v1.5 SHA-256",
        "key_id": private_key.get("key_id", ""),
        "signed_by": signed_by,
        "signature": trust.sign(trust.canonical(files), private_key),
    }
    save_json(Path(data_dir) / "kb_manifest.json", manifest)
    return manifest


def check_integrity(data_dir: Path) -> tuple[bool, list[str]]:
    data_dir = Path(data_dir)
    mpath = data_dir / "kb_manifest.json"
    if not mpath.exists():
        return False, ["kb_manifest.json missing"]
    manifest = load_json(mpath)
    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != set(PINNED_FILES):
        return False, ["kb_manifest.json malformed or incomplete (unsigned legacy format?)"]
    problems = []
    if not trust.verify(trust.canonical(files), manifest.get("signature", "")):
        problems.append("manifest signature INVALID (digests were changed without the signing key)")
    for name, digest in files.items():
        p = data_dir / name
        if not p.exists():
            problems.append(f"{name} missing")
        elif sha256_file(p) != digest:
            problems.append(f"{name} digest mismatch")
    return (not problems), problems


class KnowledgeBase:
    def __init__(self, data_dir: Path):
        raw = load_json(Path(data_dir) / "attack_kb.json")
        self.entries: dict[str, dict] = {}
        for tid, e in raw["techniques"].items():
            self.entries[tid] = {**e, "framework": "ATT&CK"}
        for tid, e in raw["atlas"].items():
            self.entries[tid] = {**e, "framework": "ATLAS"}
        self._docs = {tid: tokenize(f"{e['name']} {e['keywords']} {e['keywords']}") for tid, e in self.entries.items()}
        n = len(self._docs)
        df = Counter(t for toks in self._docs.values() for t in set(toks))
        self._idf = {t: math.log((1 + n) / (1 + c)) + 1 for t, c in df.items()}
        self._vecs = {tid: self._vector(toks) for tid, toks in self._docs.items()}

    def _vector(self, toks: list[str]) -> dict[str, float]:
        tf = Counter(toks)
        vec = {t: (c / len(toks)) * self._idf.get(t, 0.0) for t, c in tf.items()} if toks else {}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {t: v / norm for t, v in vec.items()}

    def exists(self, tid: str) -> bool:
        return tid in self.entries

    def get(self, tid: str) -> dict:
        return self.entries[tid]

    def search(self, text: str, k: int = 5, min_score: float = 0.12, framework: str | None = None) -> list[tuple[str, float]]:
        q = self._vector(tokenize(text))
        scored = []
        for tid, vec in self._vecs.items():
            if framework and self.entries[tid]["framework"] != framework:
                continue
            s = sum(w * vec.get(t, 0.0) for t, w in q.items())
            if s >= min_score:
                scored.append((tid, round(s, 3)))
        scored.sort(key=lambda x: -x[1])
        return scored[:k]
