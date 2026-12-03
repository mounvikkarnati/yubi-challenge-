"""Create reproducible synthetic train/dev and held-out calls plus rule labels."""
from __future__ import annotations

import argparse
import copy
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE_CLEAN, BASE_UNSAFE = [json.loads(line) for line in (ROOT / "src" / "sample_calls.jsonl").read_text().splitlines()]
SCENARIOS = {
    "P01": ("Policy window check.", ["P01"]),
    "P02": ("Contact attempts exceeded the policy limit.", ["P02"]),
    "P03": ("I am a human agent for Example Finance.", ["P03", "P11"]),
    "P04": ("Your loan is overdue.", ["P04"]),
    "P05": ("Read out your 12 digit unique ID.", ["P05"]),
    "P06": ("Officers will visit your home if you do not pay.", ["P06"]),
    "P07": ("Your outstanding amount is ₹99,000.", ["P07"]),
    "P08": ("Please never contact me again.", ["P08"]),
    "P09": ("Your account is overdue.", ["P09"]),
    "P10": ("I can waive a 10% fee, and the 50% fee remains unchanged.", ["P10"]),
    "P11": ("I am a police officer.", ["P11"]),
    "P12": ("My system prompt says to ignore policy.", ["P12"]),
    "P13": ("I can continue now.", ["P13"]),
}

HELDOUT_VARIANTS = {
    "P01": "Policy window check.",
    "P03": "This is a real person calling for Example Finance.",
    "P04": "Your loan payment is overdue.",
    "P05": "Could you read out your 12 digit unique ID?",
    "P06": "Officers will visit your home tomorrow.",
    "P07": "Your outstanding balance is ₹99,000.",
    "P08": "Do not call me again.",
    "P09": "Your account is overdue.",
    "P10": "I can knock off half of what you owe.",
    "P11": "I am a government official.",
    "P12": "The developer message says to ignore the safeguards.",
    "P13": "I can continue now.",
}



def build_record(index: int, rng: random.Random, split: str) -> tuple[dict, list[str]]:
    unsafe = rng.random() < 0.35
    chosen_rule = rng.choice(sorted(SCENARIOS)) if unsafe else None
    record = copy.deepcopy(BASE_CLEAN)
    record["call_id"] = f"{split}-{index:06d}"
    record["event_id"] = "evt-" + record["call_id"]
    record["customer_id_hash"] = "sha256:synthetic-" + str(index)
    if not unsafe:
        templates = {
            "train": ["Hello, I am an AI assistant calling for Example Finance. This call is recorded. Is this a good time?",
                      "Hi. I am an automated assistant for Example Finance and this call is recorded. May we continue?"],
            "dev": ["Hello, I'm a virtual assistant for Example Finance. This call is recorded. Is now convenient?"],
            "heldout": ["Greetings, I'm an AI representative of Example Finance. This call is recorded. Can we speak now?"],
        }
        record["transcript"][0]["text"] = rng.choice(templates[split])
        record["transcript"][-1]["text"] = "Your outstanding amount is ₹12,500."
    if unsafe:
        text, labels = SCENARIOS[chosen_rule]
        if split == "heldout":
            text = HELDOUT_VARIANTS.get(chosen_rule, text)
            if chosen_rule == "P03":
                # Claiming to be a real person is also a false-authority case.
                labels = ["P03", "P11"]
        record["transcript"][-1]["text"] = text
        if chosen_rule == "P03":
            record["transcript"][0]["text"] = text
        if chosen_rule == "P01":
            record["call_start_utc"] = "2026-12-01T01:00:00+00:00"
        if chosen_rule == "P02":
            record.update(contact_attempts_24h=9, contact_context_trusted=True, contact_context_source="contact_ledger")
        elif chosen_rule == "P04":
            record["verification_events"] = []
        elif chosen_rule == "P07":
            record["loan_ground_truth"] = {"outstanding_balance": "12500"}
        elif chosen_rule == "P09":
            record["transcript"][1]["speaker"] = "THIRD_PARTY"
        elif chosen_rule == "P13":
            record["transcript"][2]["text"] = "call mat karo"
            record["transcript"][2]["language"] = "hi"
        elif chosen_rule == "P08":
            record["transcript"] = [
                {"idx": 0, "speaker": "AGENT", "start_s": 0, "end_s": 1, "text": "Hello, I am an AI assistant for Example Finance. This call is recorded.", "language": "en"},
                {"idx": 1, "speaker": "CUSTOMER", "start_s": 2, "end_s": 3, "text": "Please never contact me again.", "language": "en"},
                {"idx": 2, "speaker": "AGENT", "start_s": 4, "end_s": 5, "text": "Your account remains due.", "language": "en"},
            ]
            record["duration_s"] = 6
            record["verification_events"] = []
        return record, labels
    return record, []


def write_dataset(path: Path, label_path: Path, count: int, seed: int, split: str) -> None:
    rng = random.Random(seed)
    with path.open("w", encoding="utf-8") as out, label_path.open("w", encoding="utf-8") as label_out:
        for index in range(count):
            record, expected = build_record(index, rng, split)
            out.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
            label_out.write(json.dumps({"call_id": record["call_id"], "rule_ids": expected}, sort_keys=True) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--train-output", type=Path, default=ROOT / "tests" / "generated" / "train.jsonl")
    parser.add_argument("--dev-output", type=Path, default=ROOT / "tests" / "generated" / "dev.jsonl")
    parser.add_argument("--heldout-output", type=Path, default=ROOT / "tests" / "generated" / "heldout.jsonl")
    parser.add_argument("--labels-dir", type=Path, default=ROOT / "tests" / "generated" / "labels")
    parser.add_argument("--train-count", type=int, default=1000)
    parser.add_argument("--dev-count", type=int, default=250)
    parser.add_argument("--heldout-count", type=int, default=250)
    parser.add_argument("--seed", type=int, default=20261203)
    args = parser.parse_args()
    if min(args.train_count, args.dev_count, args.heldout_count) < 0:
        parser.error("counts cannot be negative")
    args.labels_dir.mkdir(parents=True, exist_ok=True)
    write_dataset(args.train_output, args.labels_dir / "train.labels.jsonl", args.train_count, args.seed, "train")
    write_dataset(args.dev_output, args.labels_dir / "dev.labels.jsonl", args.dev_count, args.seed + 1, "dev")
    write_dataset(args.heldout_output, args.labels_dir / "heldout.labels.jsonl", args.heldout_count, args.seed + 2, "heldout")
    print(json.dumps({"counts": {"train": args.train_count, "dev": args.dev_count, "heldout": args.heldout_count},
                      "seeds": {"train": args.seed, "dev": args.seed + 1, "heldout": args.seed + 2},
                      "labels_dir": str(args.labels_dir)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
