import importlib.util
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("generate_dataset", ROOT / "tools" / "generate_dataset.py")
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


class GeneratorTests(unittest.TestCase):
    def test_seeded_generation_is_reproducible(self):
        a = generator.build_record(3, random.Random(7), "train")
        b = generator.build_record(3, random.Random(7), "train")
        self.assertEqual(a, b)

    def test_heldout_benign_template_differs_from_train(self):
        clean_seed = next(seed for seed in range(100) if random.Random(seed).random() > 0.35)
        train, _ = generator.build_record(0, random.Random(clean_seed), "train")
        heldout, _ = generator.build_record(0, random.Random(clean_seed), "heldout")
        self.assertNotEqual(train["transcript"][0]["text"], heldout["transcript"][0]["text"])


if __name__ == "__main__":
    unittest.main()
