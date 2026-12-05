"""Binary diff for legally obtained firmware versions. Read-only; no flashing."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any


def diff_firmware(before: Path | str, after: Path | str) -> dict[str, Any]:
    b = Path(before).read_bytes()
    a = Path(after).read_bytes()
    common = min(len(b), len(a))
    changed_offsets = [i for i in range(common) if b[i] != a[i]]
    return {
        "before_sha256": hashlib.sha256(b).hexdigest(),
        "after_sha256": hashlib.sha256(a).hexdigest(),
        "before_size": len(b),
        "after_size": len(a),
        "changed_offsets": changed_offsets,
        "changed_count": len(changed_offsets) + abs(len(b) - len(a)),
        "read_only": True,
        "modified": False,
    }
