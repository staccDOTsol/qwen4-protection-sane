"""Daemon options contract and egress policy (F9).

Persisted, auditable daemon options: start-on-boot, resource caps,
lane/model selection, egress policy, and receipt export. Options are
versioned; every change is appended to an audit log with a timestamp and
the previous value.
"""
import json
import os
import time
from dataclasses import dataclass

SCHEMA = 2
EGRESS_POLICIES = ("onion_only", "onion_with_lan_discovery")
LANE_MODELS = ("qwen4", "qwen4-smaller-quant", "remote-worker")

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

@dataclass(frozen=True)
class DaemonOptions:
    schema: int
    start_on_boot: bool
    resource_caps: dict          # {"cpu_pct": int|None, "mem_gib": int|None}
    lane_model: str
    egress_policy: str
    receipt_export: str          # path or "" for in-memory only

    FIELDS = ("schema", "start_on_boot", "resource_caps",
              "lane_model", "egress_policy", "receipt_export")

    def to_dict(self):
        return {f: getattr(self, f) for f in self.FIELDS}

    @classmethod
    def from_dict(cls, d):
        d = dict(validate_options(d))
        return cls(**d)

def default_options():
    return DaemonOptions(schema=SCHEMA, start_on_boot=False,
                         resource_caps={"cpu_pct": None, "mem_gib": None},
                         lane_model=LANE_MODELS[0],
                         egress_policy=EGRESS_POLICIES[0], receipt_export="")

def validate_options(d):
    require(type(d) is dict, "options must be an object")
    require(set(d) == set(DaemonOptions.FIELDS), "options field set mismatch")
    require(type(d["schema"]) is int and d["schema"] == SCHEMA, "unsupported options version")
    require(type(d["start_on_boot"]) is bool, "invalid start_on_boot")
    caps = d["resource_caps"]
    require(type(caps) is dict and set(caps) == {"cpu_pct", "mem_gib"}, "invalid resource caps")
    for k in caps.values():
        require(k is None or (type(k) is int and k > 0), "invalid resource cap value")
    require(d["lane_model"] in LANE_MODELS, "invalid lane model")
    require(d["egress_policy"] in EGRESS_POLICIES, "invalid egress policy")
    require(type(d["receipt_export"]) is str, "invalid receipt export path")
    return d

class OptionsStore:
    """Persisted, auditable daemon options. Atomic writes; append-only audit."""
    def __init__(self, path):
        self.path = path
        self.audit_path = str(path) + ".audit"

    def load(self):
        if not os.path.exists(self.path):
            return default_options()
        with open(self.path, "r", encoding="utf-8") as fh:
            return DaemonOptions.from_dict(json.load(fh))

    def save(self, options, *, now=None, actor="daemon"):
        validate_options(options.to_dict())
        now = int(time.time()) if now is None else now
        previous = None
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as fh:
                previous = json.load(fh)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(options.to_dict(), fh, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        with open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": now, "actor": actor, "previous": previous,
                                 "current": options.to_dict()}, sort_keys=True) + "\n")
        return options

    def audit(self):
        if not os.path.exists(self.audit_path):
            return []
        with open(self.audit_path, "r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]