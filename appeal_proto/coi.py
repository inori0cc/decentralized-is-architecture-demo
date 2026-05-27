"""Conflict-of-Interest gate. Closes Gap 2 (IS doc §7).

The protocol normally addresses actors by pseudonymous role tokens (I5) and
never looks behind them. That preserves controlled visibility but leaves a
substantive gap: nothing in the prototype refused to route a review to the
same legal person who issued the original decision.

This gate is the single, audited place where identity is touched. It opens
the sealed map for the named roles only, hashes the resulting identities,
and compares the hashes. The raw identities never leave this module; the
gate returns a `RoutingDecision` carrying only hashes plus an `allowed/reason`
verdict that the caller logs to the audit trail.

Mapping:
  - Cosmin Req 1 / Req 8 — Conflict-of-interest prevention
  - Sampson Art. 2 (Escalation Constraint) — independence of review path
  - Sampson Art. 5 (Minimal Disclosure) — bounded unsealing, hashes only

The full unseal() path (which would leak raw identities) is still NOT used
here. Tests assert that the wide-open counter remains at zero after a CoI
check has fired.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .identity import unseal_for_coi_check


@dataclass(frozen=True)
class RoutingDecision:
    allowed: bool
    reason: str
    authority_role: str
    reviewer_role: str
    authority_identity_hash: str
    reviewer_identity_hash: str

    def to_audit_payload(self) -> dict[str, str]:
        """Serialisable form for the `coi_check` audit entry. Carries hashes
        only — never raw identities."""
        return {
            "outcome": "allowed" if self.allowed else "blocked",
            "reason": self.reason,
            "authority_role": self.authority_role,
            "reviewer_role": self.reviewer_role,
            "authority_identity_hash": self.authority_identity_hash,
            "reviewer_identity_hash": self.reviewer_identity_hash,
        }


@dataclass
class CoIGate:
    """Single bounded-disclosure gate for conflict-of-interest detection.

    The gate holds the path to the sealed identity map. It is the only
    component in the runtime that knows where the map lives and how to
    open it. All other code paths still receive role tokens only.
    """
    sealed_map_path: Path
    _checks: list[RoutingDecision] = field(default_factory=list)

    def check_routing(self, authority_role: str, reviewer_role: str) -> RoutingDecision:
        hashes = unseal_for_coi_check(self.sealed_map_path,
                                      (authority_role, reviewer_role))
        a_hash = hashes[authority_role]
        v_hash = hashes[reviewer_role]
        if a_hash == v_hash:
            decision = RoutingDecision(
                allowed=False,
                reason="conflict-of-interest: same identity behind authority and reviewer",
                authority_role=authority_role,
                reviewer_role=reviewer_role,
                authority_identity_hash=a_hash,
                reviewer_identity_hash=v_hash,
            )
        else:
            decision = RoutingDecision(
                allowed=True,
                reason="distinct identities behind authority and reviewer",
                authority_role=authority_role,
                reviewer_role=reviewer_role,
                authority_identity_hash=a_hash,
                reviewer_identity_hash=v_hash,
            )
        self._checks.append(decision)
        return decision

    def history(self) -> list[RoutingDecision]:
        return list(self._checks)
