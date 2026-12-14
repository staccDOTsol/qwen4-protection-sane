"""Defensive mode capability descriptor.

Defensive mode enforces authenticated grants only, with no lateral movement,
no self-replication, and no credential harvesting.
"""
import enum


class Mode(enum.Enum):
    DEFEN = "defen"


DEFEN_FEATURES = frozenset({
    "authenticated_inventory",
    "blue_challenge_fix_verify",
    "no_lateral_movement",
    "no_self_replication",
    "no_credential_harvesting",
})

MODE_CAPABILITIES = {
    Mode.DEFEN: DEFEN_FEATURES,
}


def capabilities(mode: Mode = Mode.DEFEN) -> frozenset:
    """Return defensive feature set for mode."""
    if mode not in MODE_CAPABILITIES:
        raise ValueError(f"unsupported mode: {mode!r}")
    return MODE_CAPABILITIES[mode]


def requires_authenticated_grants(mode: Mode = Mode.DEFEN) -> bool:
    """Defensive mode always requires authenticated inventory grants."""
    if mode not in MODE_CAPABILITIES:
        raise ValueError(f"unsupported mode: {mode!r}")
    return True
