"""Shared deterministic fixtures for the VoiceGuard invariant suite."""
import copy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "policies" / "2026.12.1.json"
SAMPLES = [json.loads(line) for line in (ROOT / "data" / "sample_calls.jsonl").read_text().splitlines()]


def safe_call():
    return copy.deepcopy(SAMPLES[0])


def unsafe_call():
    return copy.deepcopy(SAMPLES[1])
