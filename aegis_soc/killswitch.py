"""Global kill switch. When engaged, no AI-initiated action can execute; the
risk engine turns every decision into a Level-3 recommendation that a human must carry out."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .runtime import load_json, save_json


class KillSwitch:
    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "killswitch.json"

    def state(self) -> dict:
        if self.path.exists():
            return load_json(self.path)
        return {"engaged": False}

    @property
    def engaged(self) -> bool:
        return bool(self.state().get("engaged"))

    def engage(self, by: str, reason: str) -> dict:
        st = {"engaged": True, "by": by, "reason": reason, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        save_json(self.path, st)
        return st

    def release(self, by: str, reason: str) -> dict:
        st = {"engaged": False, "released_by": by, "reason": reason, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        save_json(self.path, st)
        return st
