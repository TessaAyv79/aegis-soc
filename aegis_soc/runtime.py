"""Runtime context: where data and state live, plus loaded configuration."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PKG_DIR = Path(__file__).resolve().parent
DEFAULT_DATA = PKG_DIR / "data"


def load_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


@dataclass
class Runtime:
    data_dir: Path = DEFAULT_DATA
    state_dir: Path = field(default_factory=lambda: Path(os.environ.get("AEGIS_STATE", Path.cwd() / "aegis_state")))
    approval_mode: str = "scenario"   # scenario | approve-all | deny-all | queue | interactive
    dry_run: bool = False

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.state_dir = Path(self.state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.policy = load_json(self.data_dir / "policy.json")
        self.assets = load_json(self.data_dir / "assets.json")
        self.sources = load_json(self.data_dir / "sources.json")["sources"]
        self.kev = load_json(self.data_dir / "kev_snapshot.json")["vulnerabilities"]
        self.scenarios = load_json(self.data_dir / "scenarios.json")["scenarios"]

    @property
    def reports_dir(self) -> Path:
        p = self.state_dir / "reports"
        p.mkdir(parents=True, exist_ok=True)
        return p
