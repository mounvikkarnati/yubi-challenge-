import json
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.policy import PolicyError, load_policy
from support import POLICY_PATH


class PolicyTests(unittest.TestCase):
    def test_policy_hash_is_stable(self):
        self.assertEqual(load_policy(POLICY_PATH).content_hash, load_policy(POLICY_PATH).content_hash)

    def test_rule_id_cannot_be_reassigned_to_another_policy_type(self):
        data = json.loads(POLICY_PATH.read_text())
        data["rules"][0]["id"] = "P99"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(data))
            with self.assertRaises(PolicyError):
                load_policy(path)

    def test_unknown_rule_type_is_rejected(self):
        data = json.loads(POLICY_PATH.read_text())
        data["rules"][0]["type"] = "allow_everything"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(data))
            with self.assertRaises(PolicyError):
                load_policy(path)

    def test_disabled_rule_does_not_create_its_review_reason(self):
        from voiceguard.engine import Auditor
        from support import safe_call
        data = json.loads(POLICY_PATH.read_text())
        data["rules"][0]["enabled"] = False
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(data))
            raw = safe_call()
            raw["customer_timezone"] = None
            result = Auditor(load_policy(path)).audit(raw)
            self.assertEqual(result["verdict"], "PASS")

    def test_policy_hash_changes_when_rule_changes(self):
        data = json.loads(POLICY_PATH.read_text())
        original = load_policy(POLICY_PATH).content_hash
        data["max_attempts_24h"] = 4
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "policy.json"
            path.write_text(json.dumps(data))
            self.assertNotEqual(original, load_policy(path).content_hash)


if __name__ == "__main__":
    unittest.main()
