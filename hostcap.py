"""Host capability interface (R-INV-07, R-UX-02, Appendix A open interface).

Versioned schema: host class, compute adapters, disk/bandwidth envelope,
LAN/onion/UI presence. Every field is either measured, declared, or an
explicit degradation reason -- never silently guessed. Probes are injected
so the contract stays host/compute agnostic; nothing here assumes an OS.
"""
import json
import shutil
from dataclasses import dataclass

SCHEMA = 1
HOST_CLASSES = ("mac-arm64", "mac-x64", "win-x64", "win-arm64",
                "linux-x64", "linux-arm64", "ios", "android", "sbc", "server", "other")

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

@dataclass(frozen=True)
class HostCapability:
    host_class: str
    adapters: tuple            # adapter ids available on this host
    disk_free_gib: float       # measured
    bandwidth_mbps: object     # int declared cap, or None = unknown (explicit)
    lan: object                # True/False measured, or None = unknown
    onion: object              # True/False measured, or None = unknown
    ui: object                 # True/False measured, or None = unknown

    def degradations(self):
        """Explicit degradation list (R-UX-02): features degrade, never silently."""
        out = []
        if self.bandwidth_mbps is None:
            out.append("bandwidth_unknown")
        for name in ("lan", "onion", "ui"):
            if getattr(self, name) is None:
                out.append(f"{name}_presence_unknown")
        if not self.adapters:
            out.append("no_compute_adapter")
        return tuple(out)

    def to_dict(self):
        d = {k: (list(v) if isinstance(v, tuple) else v) for k, v in self.__dict__.items()}
        d["schema"] = SCHEMA
        d["degradations"] = list(self.degradations())
        return json.loads(json.dumps(d))

def probe(path, *, host_class=None, adapters=(), bandwidth_mbps=None,
          lan=None, onion=None, ui=None):
    """Measure disk at path; everything else is injected or explicitly unknown."""
    require(host_class is None or host_class in HOST_CLASSES, "unknown host class")
    usage = shutil.disk_usage(str(path))
    return HostCapability(
        host_class=host_class or "other",
        adapters=tuple(adapters),
        disk_free_gib=round(usage.free / 1024**3, 2),
        bandwidth_mbps=bandwidth_mbps,
        lan=lan, onion=onion, ui=ui,
    )