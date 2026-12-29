"""Hit/miss ratios from verified receipts only (F11, §5.1).

Detection hit ratio = verified catches / (verified catches + verified misses).
Fix hit ratio = fixes that verified on readback / all attempted fixes.
Coverage ratio = assets with non-stale verification / all discovered assets.
Ratios are computed only from verified receipts; denominators always published.
No ratio without a window definition. Per asset class and defensive mode.
"""
import json
import time

RECEIPT_STATUSES = frozenset({
    "unknown", "skipped", "fixed_verified", "verification_failed", "rolled_back",
    "catch_verified", "miss_verified", "verified_clean",
})
VERIFIED_CATCH = "catch_verified"
VERIFIED_MISS = "miss_verified"
VERIFIED_CLEAN = "verified_clean"
FIXED_VERIFIED = "fixed_verified"
FIX_MISSES = {"verification_failed", "rolled_back"}
COVERED_STATUSES = frozenset({FIXED_VERIFIED, VERIFIED_CATCH, VERIFIED_CLEAN})

def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def _staleness_ms(staleness_s: int, *timestamps: int) -> int:
    """Epoch seconds in unit tests; epoch milliseconds in the live loop."""
    if any(ts is not None and ts > 10**11 for ts in timestamps):
        return staleness_s * 1000
    return staleness_s

class Receipt:
    """Single action receipt per §5 spec."""
    FIELDS = ("asset", "authorization", "rule_version", "before", "change",
              "verification", "recovery", "status", "verified_at", "mode", "asset_class")

    def __init__(self, **kw):
        for f in self.FIELDS:
            require(f in kw, f"receipt missing required field {f}")
        self.__dict__.update({f: kw[f] for f in self.FIELDS})
        for f in self.FIELDS:
            v = getattr(self, f)
            require(v is not None and v != "", f"receipt field {f} is empty")
        require(self.status in RECEIPT_STATUSES, f"unknown receipt status {self.status}")
        require(type(self.verified_at) is int and self.verified_at > 0, "invalid verified_at")
        require(type(self.mode) is str and self.mode in ("defen",), "invalid mode")

    def to_dict(self):
        return {f: getattr(self, f) for f in self.FIELDS}

    @classmethod
    def from_dict(cls, d):
        return cls(**{f: d[f] for f in cls.FIELDS})

class RatioWindow:
    """Published window definition: no ratio without one (§5.1)."""
    def __init__(self, start: int, end: int, label: str = ""):
        require(type(start) is int and type(end) is int and start < end,
                "invalid window boundaries")
        self.start = start
        self.end = end
        self.label = label or f"{start}-{end}"

    def contains(self, ts: int) -> bool:
        return self.start <= ts < self.end

class ReceiptLedger:
    """Receipt store: in-memory plus optional JSONL persistence (receipt export,
    §2.4). Appends are one canonical JSON object per line. Corrupt lines are
    counted, never silently dropped, and never crash the loop."""
    def __init__(self, path=None):
        self.path = path
        self._receipts = []
        self.corrupt_lines = 0
        if path is not None:
            from pathlib import Path
            p = Path(path)
            if p.exists():
                for line in p.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    try:
                        self._receipts.append(Receipt.from_dict(json.loads(line)))
                    except (ValueError, KeyError, TypeError):
                        self.corrupt_lines += 1

    def record(self, receipt: Receipt):
        self._receipts.append(receipt)
        if self.path is not None:
            from pathlib import Path
            with open(self.path, "a", encoding="utf-8") as out:
                out.write(json.dumps(receipt.to_dict(), sort_keys=True) + "\n")

    def in_window(self, window: RatioWindow, *, mode=None, asset_class=None):
        out = []
        for r in self._receipts:
            if not window.contains(r.verified_at):
                continue
            if mode is not None and r.mode != mode:
                continue
            if asset_class is not None and r.asset_class != asset_class:
                continue
            out.append(r)
        return out

    def all_receipts(self):
        return list(self._receipts)

def detection_hit_ratio(ledger: ReceiptLedger, window: RatioWindow, *,
                        mode=None, asset_class=None):
    """verified catches / (verified catches + verified misses)."""
    receipts = ledger.in_window(window, mode=mode, asset_class=asset_class)
    catches = sum(1 for r in receipts if r.status == VERIFIED_CATCH)
    misses = sum(1 for r in receipts if r.status == VERIFIED_MISS)
    denom = catches + misses
    return {
        "ratio": "detection_hit",
        "catches": catches,
        "misses": misses,
        "denominator": denom,
        "value": (catches / denom) if denom > 0 else None,
        "window": window.label,
        "mode": mode,
        "asset_class": asset_class,
        "req": "F11",
    }

def fix_hit_ratio(ledger: ReceiptLedger, window: RatioWindow, *,
                  mode=None, asset_class=None):
    """fixes that verified on readback / all attempted fixes.
    Rolled-back and verification-failed are misses, not neutral."""
    receipts = ledger.in_window(window, mode=mode, asset_class=asset_class)
    attempted = [r for r in receipts if r.status in (FIXED_VERIFIED, *FIX_MISSES)]
    verified = sum(1 for r in attempted if r.status == FIXED_VERIFIED)
    denom = len(attempted)
    return {
        "ratio": "fix_hit",
        "verified": verified,
        "misses": denom - verified,
        "denominator": denom,
        "value": (verified / denom) if denom > 0 else None,
        "window": window.label,
        "mode": mode,
        "asset_class": asset_class,
        "req": "F11",
    }

def coverage_ratio(ledger: ReceiptLedger, window: RatioWindow,
                   discovered_assets: list, *, staleness_s: int = 3600,
                   now=None, mode=None, asset_class=None):
    """assets with non-stale verification / all discovered assets.
    Discovered-but-unauthorized assets count in the denominator (F2, F5)."""
    now = int(time.time()) if now is None else now
    covered = set()
    for r in ledger.in_window(window, mode=mode, asset_class=asset_class):
        lim = _staleness_ms(staleness_s, now, r.verified_at)
        if r.status in COVERED_STATUSES and (now - r.verified_at) <= lim:
            covered.add(r.asset)
    denom = len(discovered_assets)
    num = len(covered & set(discovered_assets))
    return {
        "ratio": "coverage",
        "covered": num,
        "denominator": denom,
        "value": (num / denom) if denom > 0 else None,
        "window": window.label,
        "staleness_s": staleness_s,
        "mode": mode,
        "asset_class": asset_class,
        "req": "F5,F11",
    }

def coverage_status(asset, *, last_verified_at=None, now=None, staleness_s=3600, open_findings=0):
    """Per-asset Protection-view status (§11, F5, F12): protected,
    needs_action, not_covered_stale, not_covered. Offline or stale coverage
    never renders as current protection."""
    now = int(time.time()) if now is None else now
    if open_findings:
        return {"asset": asset, "status": "needs_action", "reason": "open_findings"}
    if last_verified_at is None:
        return {"asset": asset, "status": "not_covered", "reason": "never_verified"}
    lim = _staleness_ms(staleness_s, now, last_verified_at)
    if now - last_verified_at > lim:
        return {"asset": asset, "status": "not_covered_stale",
                "reason": f"verified_at={last_verified_at}, staleness_s={staleness_s}"}
    return {"asset": asset, "status": "protected", "reason": "verified_within_window"}

def all_ratios(ledger: ReceiptLedger, window: RatioWindow,
               discovered_assets: list, *, staleness_s: int = 3600):
    """Convenience: compute all three ratio types for every registered mode/class."""
    out = []
    for mode in ("defen",):
        for cls in sorted({r.asset_class for r in ledger.all_receipts()}):
            out.append(detection_hit_ratio(ledger, window, mode=mode, asset_class=cls))
            out.append(fix_hit_ratio(ledger, window, mode=mode, asset_class=cls))
        out.append(coverage_ratio(ledger, window, discovered_assets,
                                  staleness_s=staleness_s, mode=mode))
    return out