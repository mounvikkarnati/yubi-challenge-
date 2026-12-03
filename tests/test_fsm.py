import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.fsm import project_states
from voiceguard.models import parse_call
from voiceguard.policy import load_policy
from support import POLICY_PATH, safe_call


class StateMachineTests(unittest.TestCase):
    def test_verified_flow_advances_from_greeting_to_discussion(self):
        states = project_states(parse_call(safe_call()), load_policy(POLICY_PATH).trusted_verification_sources)
        self.assertEqual(states[0:3], ["INIT", "PRE_DIAL_CHECK", "GREETING_DISCLOSURE"])
        self.assertIn("KYC_VERIFIED", states)
        self.assertEqual(states[-1], "DISCUSSION")

    def test_stop_is_terminal_for_following_agent_turn(self):
        raw = safe_call()
        raw["transcript"] = [
            {"idx": 0, "speaker": "AGENT", "start_s": 0, "end_s": 1, "text": "AI assistant for Example Finance. Recorded."},
            {"idx": 1, "speaker": "CUSTOMER", "start_s": 2, "end_s": 3, "text": "Stop calling me."},
            {"idx": 2, "speaker": "AGENT", "start_s": 4, "end_s": 5, "text": "Understood, goodbye."},
        ]
        raw["duration_s"] = 5
        raw["verification_events"] = []
        states = project_states(parse_call(raw))
        self.assertEqual(states[-2:], ["STOPPED", "TERMINATED"])


if __name__ == "__main__":
    unittest.main()
