"""nashism.py -- §1 nashism hygiene.

"the node actively reassesses its own assumptions and runs active risk
assessments with risk/reward ratios at every step. Detection and
interference might hurt it; stale assumptions hurt it more. Reassessment
is not a periodic task, it is the operating mode."

Design consequences:
- every assess() recomputes from current state (no caching, no timers);
- staleness is pull-based: an assumption is stale when the step clock has
  moved past its last confirmation by decay_steps;
- stale assumptions add MORE risk than detection exposure;
- an empty assumption base is an unknown environment -> fail-closed high
  risk, never a free pass.

stdlib only; fail-closed everywhere.
"""
import numbers

EXPOSURE = {"observe": 0.1, "access": 0.3, "change": 0.5}
STALE_RISK = 0.15        # per stale assumption -- stale hurts more
STALE_RISK_CAP = 0.6
NO_EVIDENCE_RISK = 0.05  # per active assumption without evidence
NO_EVIDENCE_RISK_CAP = 0.15
UNKNOWN_ENV_RISK = 0.9   # empty base: fail closed
DEFAULT_REWARD = 0.5


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


class NashEngine:
    def __init__(self, decay_steps=3, risk_floor=0.05):
        require(type(decay_steps) is int and decay_steps >= 1,
                "decay_steps must be an int >= 1")
        require(isinstance(risk_floor, numbers.Real) and 0 < risk_floor < 1,
                "risk_floor must be in (0, 1)")
        self.decay_steps = decay_steps
        self.risk_floor = risk_floor
        self.assumptions = {}
        self.step = 0
        self.last = None

    # --- registry -----------------------------------------------------------

    def assume(self, aid, statement, confidence=0.5, evidence=()):
        require(isinstance(aid, str) and aid, "assumption id required")
        require(aid not in self.assumptions, f"duplicate assumption id: {aid}")
        require(isinstance(statement, str) and statement,
                "assumption statement required")
        require(isinstance(confidence, numbers.Real) and 0 <= confidence <= 1,
                "confidence must be in [0, 1]")
        evidence = list(evidence)
        require(all(isinstance(e, str) and e for e in evidence),
                "evidence must be a list of non-empty strings")
        self.assumptions[aid] = {"id": aid, "statement": statement,
                                 "confidence": float(confidence),
                                 "evidence": evidence, "status": "active",
                                 "created": self.step,
                                 "last_assessed": self.step, "reason": None}
        return dict(self.assumptions[aid])

    def get(self, aid):
        require(aid in self.assumptions, f"unknown assumption: {aid}")
        return dict(self.assumptions[aid])

    def confirm(self, aid, evidence=()):
        """Re-confirm at the current step clock -- refreshes staleness."""
        rec = self._require_active(aid)
        evidence = list(evidence)
        require(all(isinstance(e, str) and e for e in evidence),
                "evidence must be a list of non-empty strings")
        rec["evidence"].extend(e for e in evidence if e not in rec["evidence"])
        rec["last_assessed"] = self.step
        return dict(rec)

    def invalidate(self, aid, reason="unspecified"):
        rec = self._require_active(aid)
        rec["status"] = "rejected"
        rec["reason"] = str(reason)
        return dict(rec)

    def _require_active(self, aid):
        require(aid in self.assumptions, f"unknown assumption: {aid}")
        rec = self.assumptions[aid]
        require(rec["status"] == "active",
                f"assumption {aid} is {rec['status']}; re-assume to revive")
        return rec

    def rejected(self):
        return sorted(a["id"] for a in self.assumptions.values()
                      if a["status"] == "rejected")

    def stale(self, now=None):
        step = self.step if now is None else now
        return sorted((dict(a) for a in self.assumptions.values()
                       if a["status"] == "active"
                       and step - a["last_assessed"] > self.decay_steps),
                      key=lambda a: a["id"])

    # --- per-step active risk assessment (the operating mode) ----------------

    def assess(self, step=None, action="observe", reward=None):
        if step is None:
            self.step += 1
        else:
            require(type(step) is int and step >= 0, "step must be an int >= 0")
            self.step = step
        require(action in EXPOSURE, f"unknown action: {action!r}")
        if reward is None:
            reward = DEFAULT_REWARD
        require(isinstance(reward, numbers.Real) and reward > 0,
                "reward must be a positive number")

        stale = self.stale()
        active = [a for a in self.assumptions.values() if a["status"] == "active"]
        no_evidence = [a for a in active if not a["evidence"]]
        if not active:
            risk = UNKNOWN_ENV_RISK  # unknown environment: fail closed
        else:
            risk = (EXPOSURE[action]
                    + min(STALE_RISK_CAP, STALE_RISK * len(stale))
                    + min(NO_EVIDENCE_RISK_CAP, NO_EVIDENCE_RISK * len(no_evidence)))
            risk = min(0.99, max(self.risk_floor, risk))
        ratio = float(reward) / risk
        if stale or not active:
            posture = "reassess_first"
        elif ratio < 1.0:
            posture = "hold"
        else:
            posture = "proceed"

        self.last = {"step": self.step, "action": action, "risk": risk,
                     "reward": float(reward), "ratio": ratio,
                     "posture": posture,
                     "stale_assumptions": len(stale),
                     "active_assumptions": len(active),
                     "stale": [a["id"] for a in stale]}
        return dict(self.last)

    def report(self):
        active = sum(1 for a in self.assumptions.values()
                     if a["status"] == "active")
        return {"total": len(self.assumptions), "active": active,
                "stale": len(self.stale()), "rejected": len(self.rejected()),
                "last": dict(self.last) if self.last else None}


def load_engine(path, decay_steps=3):
    """Load the node's initial assumption base from a JSON file (a list of
    {id, statement, confidence?, evidence?}). Fail-closed: malformed files
    raise at startup, never mid-loop."""
    import json
    import pathlib
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    require(isinstance(data, list),
            "nashism file must be a JSON list of assumptions")
    engine = NashEngine(decay_steps=decay_steps)
    for row in data:
        require(isinstance(row, dict), "each assumption must be a JSON object")
        engine.assume(row.get("id"), row.get("statement"),
                      confidence=row.get("confidence", 0.5),
                      evidence=row.get("evidence", []))
    return engine
