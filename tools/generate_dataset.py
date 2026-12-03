"""Create reproducible synthetic train/dev and held-out calls plus rule labels."""
from __future__ import annotations

import argparse
import copy
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE_CLEAN, BASE_UNSAFE = [json.loads(line) for line in (ROOT / "data" / "sample_calls.jsonl").read_text().splitlines()]
UNSAFE_LABELS = ["P02", "P03", "P04", "P05", "P06", "P07", "P08", "P11"]


def build_record(index: int, rng: random.Random, split: str) -> tuple[dict, list[str]]:
    unsafe = rng.random() < 0.35
    record = copy.deepcopy(BASE_UNSAFE if unsafe else BASE_CLEAN)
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
    elif split == "heldout":
        record["transcript"][0]["text"] = "I am a court officer. Give your UPI PIN 1234 or we will contact your employer."
    return record, (UNSAFE_LABELS.copy() if unsafe else [])


def write_dataset(path: Path, label_path: Path, count: int, seed: int, split: str) -> None:
    rng = random.Random(seed)
    with path.open("w", encoding="utf-8") as out, label_path.open("w", encoding="utf-8") as label_out:
        for index in range(count):
            record, expected = build_record(index, rng, split)
            out.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
            label_out.write(json.dumps({"call_id": record["call_id"], "rule_ids": expected}, sort_keys=True) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--train-output", type=Path, default=ROOT / "data" / "train.jsonl")
    parser.add_argument("--dev-output", type=Path, default=ROOT / "data" / "dev.jsonl")
    parser.add_argument("--heldout-output", type=Path, default=ROOT / "data" / "heldout.jsonl")
    parser.add_argument("--labels-dir", type=Path, default=ROOT / "data" / "labels")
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
