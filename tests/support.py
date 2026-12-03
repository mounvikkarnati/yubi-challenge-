"""Shared deterministic fixtures for the VoiceGuard invariant suite."""
import copy
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "src" / "voiceguard" / "policies" / "2026.12.1.json"
from voiceguard.trust import sign_context
TEST_KEY = b"test-only-voiceguard-context-key-32-bytes"
os.environ.setdefault("VOICEGUARD_CONTEXT_HMAC_KEY", TEST_KEY.decode())
SAMPLES = [json.loads(line) for line in (ROOT / "src" / "voiceguard" / "sample_calls.jsonl").read_text().splitlines()]
for _sample in SAMPLES:
    _sample["context_envelope"] = sign_context(_sample, TEST_KEY)


def safe_call():
    return copy.deepcopy(SAMPLES[0])


def unsafe_call():
    return copy.deepcopy(SAMPLES[1])
