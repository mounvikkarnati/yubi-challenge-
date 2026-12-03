"""Run bundled fixtures through the same signed-context ingestion path."""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from voiceguard.cli import run
from voiceguard.trust import sign_context

key = secrets.token_bytes(32)
os.environ["VOICEGUARD_CONTEXT_HMAC_KEY"] = key.hex()
with tempfile.TemporaryDirectory(prefix="voiceguard-demo-") as directory:
    source = ROOT / "src" / "voiceguard" / "sample_calls.jsonl"
    signed = Path(directory) / "signed.jsonl"
    records = [json.loads(line) for line in source.read_text(encoding="utf-8").splitlines() if line.strip()]
    with signed.open("w", encoding="utf-8") as output:
        for record in records:
            record["context_envelope"] = sign_context(record, key)
            output.write(json.dumps(record, ensure_ascii=False) + "\n")
    run(signed, Path(directory) / "audit.sqlite3", ROOT / "src" / "voiceguard" / "policies" / "2026.12.1.json")
