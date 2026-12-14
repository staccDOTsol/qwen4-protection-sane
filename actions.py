"""Model policy enforcement (F6, §3).

The model interprets evidence and proposes from registered defensive actions
only. It does not receive a shell, credentials, payment details, or authority
to install new action types. Grants, action schemas, verification and spend
are enforced outside the model.
"""
import re

FORBIDDEN_CONTEXT_KEYS = frozenset({
    "shell", "command", "cmd", "credentials", "credential", "secret", "secrets",
    "password", "token", "api_key", "apikey", "payment", "payment_details",
    "card", "cvv", "wallet", "private_key", "env", "environment",
})

class Action:
    """One registered defensive action. The registry is closed: the model
    cannot install new action types (§3, F6)."""
    FIELDS = ("action_id", "operations", "reversible", "risk", "schema")

    def __init__(self, **kw):
        for f in self.FIELDS:
            if f not in kw:
                raise ValueError(f"action missing field {f}")
        self.__dict__.update({f: kw[f] for f in self.FIELDS})
        if self.action_id not in ACTION_REGISTRY:
            raise ValueError(f"unregistered action_id {self.action_id}")
        registered = ACTION_REGISTRY[self.action_id]
        if set(self.operations) != set(registered["operations"]):
            raise ValueError("action operations diverge from registration")
        if self.risk != registered["risk"]:
            raise ValueError("action risk diverges from registration")
        if self.reversible != registered["reversible"]:
            raise ValueError("action reversibility diverges from registration")

def sanitize_model_context(payload):
    """Strip shell/credentials/payment/env from anything handed to the model.
    Returns (clean, stripped_keys). Fail-closed on nested structures."""
    stripped = []
    def walk(obj, path=""):
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                kl = str(k).lower()
                if kl in FORBIDDEN_CONTEXT_KEYS or kl.endswith(("_token", "_secret", "_key")):
                    stripped.append(f"{path}{k}")
                    continue
                out[k] = walk(v, f"{path}{k}.")
            return out
        if isinstance(obj, list):
            return [walk(v, path) for v in obj]
        return obj
    return walk(payload), stripped

# Closed registry of defensive actions (F6). Adding an action type is a code
# change with tests, never a model-issued grant.
ACTION_REGISTRY = {
    "repair_file_mode": {"operations": frozenset({"repair"}), "reversible": True,
                         "risk": "low",
                         "schema": {"asset": "str", "before": "str", "desired": "str"}},
    "quarantine_artifact": {"operations": frozenset({"repair"}), "reversible": True,
                             "risk": "low",
                             "schema": {"sha256": "str", "reason": "str"}},
    "recheck_grant": {"operations": frozenset({"observe", "challenge_controls"}),
                      "reversible": True, "risk": "low",
                      "schema": {"asset": "str", "authority": "str"}},
    "restart_daemon": {"operations": frozenset({"repair"}), "reversible": True,
                       "risk": "medium",
                       "schema": {"scope": "str"}},
    "rotate_worker_key": {"operations": frozenset({"repair"}), "reversible": False,
                          "risk": "high",
                          "schema": {"worker_key": "str"}},
}

MAX_AUTO_RISK = "low"  # pre-authorized low-risk drift only (§2.3 defen CTA)
RISK_ORDER = ("low", "medium", "high")

def registered_actions():
    return tuple(sorted(ACTION_REGISTRY))

def propose(finding):
    """Map a verified finding to its registered action. Unknown findings get
    no action -- the model never invents one (F6)."""
    fid = finding.get("action_id")
    if fid not in ACTION_REGISTRY:
        return {"status": "no_registered_action", "finding": fid}
    reg = ACTION_REGISTRY[fid]
    return {"status": "proposed", "action_id": fid, "reversible": reg["reversible"],
            "risk": reg["risk"], "schema": dict(reg["schema"]),
            "auto_eligible": RISK_ORDER.index(reg["risk"]) <= RISK_ORDER.index(MAX_AUTO_RISK)}

def is_shell_like(command):
    """Defense in depth: no shell-shaped strings reach the action layer."""
    return bool(re.search(r"[;&|`$>]", str(command)))