"""Verified historical Judge snapshot for compatibility controls only."""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any

REFERENCE_COMMIT = "69db077317bd8a89777c7670295539ed93145f46"
REFERENCE_BLOB = "e75db71870a99b49d99df49f102bda06770b858b"
REFERENCE_SHA256 = "62fb8e58f22443c4b67e46fefa1bb64794201baf050c1c25e5905832d197e808"


@cache
def historical_judge_class() -> type:
    """Load exact source bytes after checking the frozen, reviewable baseline."""
    path = Path(__file__).with_name("judge_69db077.py.txt")
    source = path.read_bytes()
    git_blob = hashlib.sha1(b"blob " + str(len(source)).encode() + b"\0" + source).hexdigest()
    if git_blob != REFERENCE_BLOB or hashlib.sha256(source).hexdigest() != REFERENCE_SHA256:
        raise RuntimeError("historical Judge snapshot differs from the frozen reference")
    namespace: dict[str, Any] = {"__name__": "historical_clawkeeper_judge"}
    exec(compile(source, str(path), "exec"), namespace)
    return namespace["Judge"]


def baseline_metadata() -> dict[str, Any]:
    historical_judge_class()
    manifest = json.loads(Path(__file__).with_name("manifest.json").read_text())
    if (manifest["reference_commit"] != REFERENCE_COMMIT
            or manifest["git_blob"] != REFERENCE_BLOB
            or manifest["sha256"] != REFERENCE_SHA256):
        raise RuntimeError("historical Judge manifest does not match the frozen reference")
    return {
        **manifest,
        "source_snapshot_verified": True,
        "method": "exact historical Judge source snapshot, evaluated with a legacy dictionary input",
        "scope": "A/B historical compatibility controls only; incomplete tool arguments and an intentionally unsafe simulated outbox, not the current Keeper or a matched security ablation",
    }
