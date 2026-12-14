"""Compute adapter contract (R-ROLE-04, R-INF-06, Appendix A open interface).

A versioned interface binding a run profile to a backend: formats, quants,
context, determinism properties, host requirements. No capability is
"works only on backend X" -- compatibility is judged against this contract,
never a named backend. TensorFold is the reference adapter, not the only one.
The registry below is declared data; the support matrix is test-based (R-INF-06).
"""
from dataclasses import dataclass

SCHEMA = 1
DETERMINISM_MODES = ("attested", "declared_tolerance", "non_deterministic")

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

@dataclass(frozen=True)
class RunProfile:
    """Compute-adapter neutral (R-CAT-03): multiple adapters may satisfy one profile."""
    profile_id: str
    model_digest: str          # SHA-256 of the pinned checkpoint
    quant: str
    context_tokens: int
    required_files: tuple      # repo-relative paths
    tokenizer: str
    template: str
    adapter_ids: tuple         # adapter ids declared to satisfy this profile

    def to_dict(self):
        d = {k: (list(v) if isinstance(v, tuple) else v) for k, v in self.__dict__.items()}
        d["schema"] = SCHEMA
        return d

@dataclass(frozen=True)
class AdapterSpec:
    adapter_id: str
    version: str
    formats: tuple
    quants: tuple
    max_context: int
    determinism: str           # in DETERMINISM_MODES
    host_requirements: dict    # declared floors, e.g. {"disk_gib": 40}

    def satisfies(self, profile, *, disk_free_gib=None):
        """Contract check (R-INF-02): compatibility against the adapter contract."""
        if self.adapter_id not in profile.adapter_ids:
            return False, "adapter_not_declared_for_profile"
        if profile.quant not in self.quants:
            return False, "quant_unsupported"
        if profile.context_tokens > self.max_context:
            return False, "context_exceeds_adapter"
        floor = self.host_requirements.get("disk_gib")
        if floor is not None and disk_free_gib is not None and disk_free_gib < floor:
            return False, "host_below_declared_floor"
        return True, "compatible"

# Reference adapter (R-INF-06). Declared values only; matrix entries are earned by tests.
TENSORFOLD = AdapterSpec(
    adapter_id="tensorfold", version="1",
    formats=("gguf",), quants=("tfq", "Q4_K_M", "Q8_0", "F16"),
    max_context=131072, determinism="attested",
    host_requirements={"disk_gib": 0},
)
REGISTRY = {TENSORFOLD.adapter_id: TENSORFOLD}

def get(adapter_id):
    require(adapter_id in REGISTRY, f"unknown adapter {adapter_id!r}")
    return REGISTRY[adapter_id]

def compatible_adapters(profile, capability):
    """All registry adapters satisfying profile on this host (possibly several)."""
    return tuple(spec for spec in REGISTRY.values()
                 if spec.satisfies(profile, disk_free_gib=capability.disk_free_gib)[0])