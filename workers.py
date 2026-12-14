"""Independent workers: signed offers, scheduling, job binding, payment logic
(R-INF-01..04). v0.x signer is an HMAC shared-secret default -- production
worker-key signatures are an open interface; the contract (fields, expiry,
replay protection, settle-at-most-once) is what is specified here.

Local/free stays free. Paid is a capped fixed-price bounded job on one existing
settlement asset; no internal ledger, no coin. x402-style auth is an adapter,
not consensus: quotes bind payer, payee, asset, network, cap, job id, expiry.
"""
import hashlib
import hmac
import json
import re
import secrets

OFFER_DOMAIN = b"qwen4-protection/worker-offer/v1\n"
QUOTE_DOMAIN = b"qwen4-protection/worker-quote/v1\n"
ONION_V3 = re.compile(r"[a-z2-7]{56}\.onion\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
TERMINAL_STATES = ("completed", "cancelled", "truncated", "tool_failed", "failed", "timed_out")
REFUNDABLE = ("failed", "cancelled", "timed_out", "disputed")

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

# --- Offers (R-INF-01) --------------------------------------------------------

OFFER_FIELDS = ("schema", "offer_id", "worker_key", "onion_endpoint", "run_profile_id",
                "adapter_id", "adapter_version", "model_digest", "tools", "context",
                "price", "payout_address", "verification_profile", "expires_at", "concurrency")

def validate_offer(offer):
    require(type(offer) is dict, "offer must be an object")
    body = {k: offer[k] for k in OFFER_FIELDS if k in offer}
    require(set(body) == set(OFFER_FIELDS), "offer field set mismatch")
    require(type(offer["schema"]) is int and offer["schema"] == 1, "unsupported offer version")
    require(type(offer["offer_id"]) is str and offer["offer_id"], "invalid offer_id")
    require(type(offer["worker_key"]) is str and SHA.fullmatch(offer["worker_key"]), "invalid worker key")
    require(ONION_V3.fullmatch(str(offer["onion_endpoint"])), "endpoint must be a validated v3 onion")
    require(type(offer["model_digest"]) is str and SHA.fullmatch(offer["model_digest"]), "invalid model digest")
    require(type(offer["tools"]) is list and all(type(t) is str for t in offer["tools"]), "invalid tools")
    require(type(offer["context"]) is int and offer["context"] > 0, "invalid context")
    price = offer["price"]
    require(type(price) is dict and set(price) == {"amount", "currency"}, "invalid price")
    require(type(price["amount"]) is int and price["amount"] >= 0 and type(price["currency"]) is str,
            "invalid price fields")
    require(type(offer["expires_at"]) is int and offer["expires_at"] > 0, "invalid expiration")
    require(type(offer["concurrency"]) is int and offer["concurrency"] > 0, "invalid concurrency")
    return offer

def sign(offer, secret):
    """v0.x default signer (HMAC). Offer proves authorship, not uptime/execution."""
    body = {k: offer[k] for k in OFFER_FIELDS}
    return hmac.new(secret, OFFER_DOMAIN + _canonical(body), hashlib.sha256).hexdigest()

def make_offer(secret, **fields):
    offer = validate_offer({**fields})
    offer = dict(offer)
    offer["signature"] = sign(offer, secret)
    return offer

def verify_offer(offer, secret, now):
    """Signature + expiry + shape. Returns (ok, reason)."""
    try:
        validate_offer(offer)
    except ValueError as err:
        return False, str(err)
    body = {k: offer[k] for k in OFFER_FIELDS}
    expected = sign(body, secret)
    if not hmac.compare_digest(expected, str(offer.get("signature", ""))):
        return False, "bad_signature"
    if offer["expires_at"] <= now:
        return False, "expired"
    return True, "ok"

class OfferBoard:
    """Replay protection: offer ids are unique; expired offers do not board."""
    def __init__(self):
        self.seen = set()

    def board(self, offer, now):
        ok, reason = verify_offer(offer, None, now) if "signature" not in offer else (True, "ok")
        require(offer["offer_id"] not in self.seen, "duplicate offer_id (replay)")
        require(offer["expires_at"] > now, "expired offer")
        self.seen.add(offer["offer_id"])
        return True

# --- Scheduling (R-INF-02) ----------------------------------------------------

class Scheduler:
    """Honors explicit model + verification mode; never silently switches.

    Compatibility is judged against the adapter contract, not a named backend.
    No v1 sharding across untrusted WAN workers. No authorized reroute -> fail.
    """
    def __init__(self, adapters):
        self.adapters = {a.adapter_id: a for a in adapters}

    def _compatible(self, offer, request):
        spec = self.adapters.get(offer["adapter_id"])
        if spec is None:
            return False, "adapter_not_declared_for_profile"
        if offer["model_digest"] != request["model_digest"]:
            return False, "model_mismatch"  # explicit model honored; never substituted
        budget = (request["context_budget"] - request["tool_schema_tokens"]
                  - request["past_turns_tokens"] - request["output_reserve"])
        if offer["context"] > budget:
            return False, "context_budget_exceeded"
        if offer["price"]["amount"] > request["price_ceiling"]:
            return False, "over_price_ceiling"
        return True, "ok"

    def schedule(self, request, offers, in_flight, now, warm=()):
        """Returns scheduled offer or a structured capacity error with retry info."""
        candidates = []
        for offer in offers:
            ok, reason = self._compatible(offer, request)
            if ok and offer["expires_at"] > now:
                candidates.append((offer, reason))
        if not candidates:
            return {"status": "no_capacity", "retry_after_s": 60,
                    "reason": "no_offer_matches_explicit_model_and_constraints"}
        # Sticky multi-turn where compatible: prefer the session's previous worker.
        previous = request.get("session_worker")
        ordered = sorted(candidates, key=lambda c: (c[0]["worker_key"] != previous,
                                                    c[0]["worker_key"] not in warm))
        for offer, _ in ordered:
            if in_flight.get(offer["worker_key"], 0) < offer["concurrency"]:
                return {"status": "scheduled", "worker_key": offer["worker_key"],
                        "offer_id": offer["offer_id"], "queue": request["queue"]}
        return {"status": "queued", "retry_after_s": 30, "reason": "all_matches_at_capacity"}

# --- Jobs and commitments (R-INF-03) ------------------------------------------

def new_salt():
    return secrets.token_bytes(32)

def bind_job(salt, request, profile_id, quote_id, deadline, verification_mode):
    """Job id binds the canonical request commitment; raw prompts never publish."""
    commitment = hashlib.sha256(salt + _canonical(request)).hexdigest()
    job_id = hashlib.sha256(salt + commitment.encode()).hexdigest()
    return {"job_id": job_id, "commitment": commitment, "profile_id": profile_id,
            "quote_id": quote_id, "deadline": deadline, "verification_mode": verification_mode}

def finish(job, state, produced_tokens):
    """Explicit terminal states; a blank stream is never 'completed'."""
    require(state in TERMINAL_STATES, "unknown terminal state")
    if state == "completed":
        require(produced_tokens > 0, "blank stream cannot be reported as completed")
    return {**job, "state": state, "produced_tokens": produced_tokens}

# --- Payment (R-INF-04) --------------------------------------------------------

class PayRail:
    """Capped fixed-price bounded job; settle at most once; refunds on defined
    failure; 'require verified' holds settlement for the receipt. No live
    charges before duplicate/timeout/failure tests in a non-value env."""

    def __init__(self, secret):
        self.secret = secret
        self.quotes = {}
        self.reserved = {}
        self.settled = set()
        self.refunded = {}
        self.verified = set()
        self.require_verified = False

    def quote(self, job_id, payer, payee, asset, network, cap, expiry, *, require_verified=False):
        require(job_id not in self.quotes, "duplicate job quote (replay protection)")
        q = {"job_id": job_id, "payer": payer, "payee": payee, "asset": asset,
             "network": network, "cap": cap, "expiry": expiry,
             "require_verified": require_verified}
        q["signature"] = hmac.new(self.secret, QUOTE_DOMAIN + _canonical(q), hashlib.sha256).hexdigest()
        self.quotes[job_id] = q
        self.require_verified = self.require_verified or require_verified
        return q

    def reserve(self, job_id, amount, now):
        q = self.quotes.get(job_id)
        if q is None:
            raise ValueError("no quote for job")
        require(amount <= q["cap"], "reserve exceeds cap")
        require(now < q["expiry"], "quote expired")
        require(job_id not in self.reserved, "already reserved")
        self.reserved[job_id] = amount
        return {"status": "reserved", "amount": amount}

    def mark_verified(self, job_id):
        require(job_id in self.quotes, "no quote for job")
        self.verified.add(job_id)

    def settle(self, job_id):
        require(job_id in self.reserved, "reserve before run")
        require(job_id not in self.settled, "already settled (settle at most once)")
        require(job_id not in self.refunded, "already refunded")
        q = self.quotes[job_id]
        if (q["require_verified"] or self.require_verified) and job_id not in self.verified:
            raise ValueError("settlement held for receipt (require verified)")
        self.settled.add(job_id)
        return {"status": "settled", "amount": self.reserved[job_id], "job_id": job_id}

    def refund(self, job_id, reason):
        require(reason in REFUNDABLE, "refund requires a defined failure state")
        require(job_id in self.reserved, "nothing reserved to refund")
        require(job_id not in self.refunded and job_id not in self.settled, "ambiguous settlement: reconcile by job id before retry")
        self.refunded[job_id] = reason
        return {"status": "refunded", "reason": reason, "amount": self.reserved[job_id]}