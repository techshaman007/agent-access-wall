import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent_access_wall import Passport, PermissionGate

SECRET = b"test-secret"
NOW = 1_800_000_000.0


def make_passport(**overrides):
    kwargs = dict(
        agent_id="travel-agent-7",
        owner="douglass@example.com",
        purpose="book the owner's flight to Dayton",
        scopes=("flights.search", "flights.book", "payments.charge"),
        ttl_seconds=3600,
        secret=SECRET,
        now=NOW,
    )
    kwargs.update(overrides)
    return Passport.issue(**kwargs)


class TestPermissionGate(unittest.TestCase):
    def setUp(self):
        self.gate = PermissionGate(secret=SECRET)

    def test_allowed_in_scope_call(self):
        decision = self.gate.check(make_passport(), "flights.search", now=NOW)
        self.assertTrue(decision.allowed)

    def test_denied_out_of_scope_call(self):
        decision = self.gate.check(make_passport(), "records.delete", now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("out of scope", decision.reason)

    def test_denied_expired_passport(self):
        passport = make_passport(ttl_seconds=60, now=NOW - 7200)
        decision = self.gate.check(passport, "flights.search", now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("expired", decision.reason)

    def test_consequential_tool_requires_human_approval(self):
        decision = self.gate.check(make_passport(), "payments.charge", now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("human approval", decision.reason)

    def test_consequential_tool_allowed_with_human_approval(self):
        decision = self.gate.check(make_passport(), "payments.charge",
                                   human_approved=True, now=NOW)
        self.assertTrue(decision.allowed)

    def test_tampered_passport_denied(self):
        passport = make_passport()
        passport.scopes = passport.scopes + ("records.delete",)  # forge a scope
        decision = self.gate.check(passport, "records.delete",
                                   human_approved=True, now=NOW)
        self.assertFalse(decision.allowed)
        self.assertIn("bad signature", decision.reason)

    def test_wrong_secret_denied(self):
        gate = PermissionGate(secret=b"some-other-secret")
        decision = gate.check(make_passport(), "flights.search", now=NOW)
        self.assertFalse(decision.allowed)

    def test_every_decision_is_audited(self):
        passport = make_passport()
        self.gate.check(passport, "flights.search", now=NOW)
        self.gate.check(passport, "records.delete", now=NOW)
        self.assertEqual(len(self.gate.audit_log), 2)
        self.assertEqual([e["allowed"] for e in self.gate.audit_log],
                         [True, False])
        self.assertEqual(self.gate.audit_log[0]["owner"],
                         "douglass@example.com")


if __name__ == "__main__":
    unittest.main()
