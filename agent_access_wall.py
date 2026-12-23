#!/usr/bin/env python3
"""Agent Access Wall — a clean-room demo of an agent passport + permission gate.

The problem this demonstrates: AI agents go online with no identity, so
websites treat them like bots and answer "access denied." The fix shown
here is not a smarter agent or a better disguise. It is a passport.

An agent shows up with:
  - a name        (agent_id)
  - a boss        (owner — the accountable human/organization)
  - a purpose     (why it is here)
  - a hall pass   (scoped permissions + expiry, HMAC-signed)
  - a paper trail (append-only audit log of every decision)

The gate denies by default and says exactly why. Consequential tools
(spending money, sending messages, deleting data) additionally require
an explicit human-approval flag on the call.

Python standard library only. This is a teaching demo, not production
auth: a real deployment would use asymmetric signatures (so verifiers
never hold the signing secret), key rotation, and revocation lists.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field

# Tools that change the world need a human in the loop, every time,
# even when the passport's scopes allow them.
CONSEQUENTIAL_TOOLS = {"payments.charge", "messages.send", "records.delete"}


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _sign(payload: dict, secret: bytes) -> str:
    return hmac.new(secret, _canonical(payload), hashlib.sha256).hexdigest()


@dataclass
class Passport:
    """A signed hall pass for one agent, issued by its owner."""

    agent_id: str          # the name
    owner: str             # the boss (accountable human / organization)
    purpose: str           # why the agent is here
    scopes: tuple          # e.g. ("flights.search", "flights.book")
    issued_at: float
    expires_at: float
    signature: str = ""

    def payload(self) -> dict:
        return {
            "agent_id": self.agent_id,
            "owner": self.owner,
            "purpose": self.purpose,
            "scopes": list(self.scopes),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    @classmethod
    def issue(cls, *, agent_id, owner, purpose, scopes, ttl_seconds, secret,
              now=None):
        now = time.time() if now is None else now
        passport = cls(agent_id=agent_id, owner=owner, purpose=purpose,
                       scopes=tuple(scopes), issued_at=now,
                       expires_at=now + ttl_seconds)
        passport.signature = _sign(passport.payload(), secret)
        return passport

    def verify(self, secret: bytes) -> bool:
        expected = _sign(self.payload(), secret)
        return hmac.compare_digest(expected, self.signature)


@dataclass
class Decision:
    allowed: bool
    reason: str
    tool: str
    agent_id: str

    def __str__(self) -> str:
        verdict = "ALLOWED" if self.allowed else "ACCESS DENIED"
        return f"{verdict}: {self.agent_id} -> {self.tool} ({self.reason})"


@dataclass
class PermissionGate:
    """Deny by default. Every decision is written to the audit log."""

    secret: bytes
    audit_log: list = field(default_factory=list)

    def check(self, passport: Passport, tool: str, *,
              human_approved: bool = False, now=None) -> Decision:
        now = time.time() if now is None else now
        decision = self._decide(passport, tool, human_approved, now)
        self.audit_log.append({
            "at": now,
            "agent_id": passport.agent_id,
            "owner": passport.owner,
            "tool": tool,
            "allowed": decision.allowed,
            "reason": decision.reason,
            "human_approved": human_approved,
        })
        return decision

    def _decide(self, passport, tool, human_approved, now) -> Decision:
        def deny(reason):
            return Decision(False, reason, tool, passport.agent_id)

        if not passport.verify(self.secret):
            return deny("bad signature — passport was not issued by the "
                        "claimed owner, or was tampered with")
        if now >= passport.expires_at:
            return deny("passport expired — owner must re-issue")
        if tool not in passport.scopes:
            return deny(f"out of scope — passport covers "
                        f"{sorted(passport.scopes)}, not {tool!r}")
        if tool in CONSEQUENTIAL_TOOLS and not human_approved:
            return deny("consequential tool — human approval required "
                        "before this call can proceed")
        return Decision(True, f"in scope for purpose {passport.purpose!r}, "
                              f"owner {passport.owner!r} accountable",
                        tool, passport.agent_id)


def demo() -> None:
    secret = b"demo-only-secret-not-for-production"
    gate = PermissionGate(secret=secret)
    now = 1_800_000_000.0  # fixed clock so the demo output is stable

    passport = Passport.issue(
        agent_id="travel-agent-7",
        owner="douglass@example.com",
        purpose="book the owner's flight to Dayton",
        scopes=("flights.search", "flights.book", "payments.charge"),
        ttl_seconds=3600,
        secret=secret,
        now=now,
    )
    expired = Passport.issue(
        agent_id="travel-agent-7",
        owner="douglass@example.com",
        purpose="book the owner's flight to Dayton",
        scopes=("flights.search",),
        ttl_seconds=60,
        secret=secret,
        now=now - 7200,  # issued two hours ago, lived one minute
    )

    print("== The wall, done right ==")
    print(gate.check(passport, "flights.search", now=now))            # allowed
    print(gate.check(passport, "records.delete", now=now))            # out of scope
    print(gate.check(expired, "flights.search", now=now))             # expired
    print(gate.check(passport, "payments.charge", now=now))           # needs human
    print(gate.check(passport, "payments.charge",
                     human_approved=True, now=now))                   # approved
    print()
    print(f"Audit log: {len(gate.audit_log)} decisions recorded, "
          f"{sum(e['allowed'] for e in gate.audit_log)} allowed, "
          f"{sum(not e['allowed'] for e in gate.audit_log)} denied.")


if __name__ == "__main__":
    demo()
