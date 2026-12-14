import unittest
import workers
from workers import OfferBoard, PayRail, Scheduler, bind_job, finish, make_offer, verify_offer
from adapter import TENSORFOLD
from support import make_offer as fixture_offer, make_request, ONION

SECRET = b"test-secret"
NOW = 1_900_000_000

class OfferTest(unittest.TestCase):
    def test_sign_then_verify(self):
        offer = fixture_offer(SECRET)
        ok, reason = verify_offer(offer, SECRET, NOW)
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

    def test_tampered_signature_fails(self):
        offer = fixture_offer(SECRET)
        offer["signature"] = "0" * 64
        ok, reason = verify_offer(offer, SECRET, NOW)
        self.assertFalse(ok)
        self.assertEqual(reason, "bad_signature")

    def test_wrong_secret_fails(self):
        offer = fixture_offer(SECRET)
        ok, _ = verify_offer(offer, b"other-secret", NOW)
        self.assertFalse(ok)

    def test_expired_fails(self):
        offer = fixture_offer(SECRET)
        ok, reason = verify_offer(offer, SECRET, offer["expires_at"])
        self.assertFalse(ok)
        self.assertEqual(reason, "expired")

    def test_non_v3_endpoint_rejected(self):
        with self.assertRaises(ValueError):
            fixture_offer(SECRET, onion_endpoint="worker.example.com")

    def test_board_rejects_replay(self):
        board = OfferBoard()
        offer = fixture_offer(SECRET)
        self.assertTrue(board.board(offer, NOW))
        with self.assertRaises(ValueError):
            board.board(offer, NOW)

class SchedulerTest(unittest.TestCase):
    def setUp(self):
        self.sched = Scheduler(adapters=(TENSORFOLD,))
        self.request = make_request()

    def test_happy_schedule(self):
        out = self.sched.schedule(self.request, [fixture_offer(SECRET)], {}, NOW, warm=("b" * 64,))
        self.assertEqual(out["status"], "scheduled")
        self.assertEqual(out["worker_key"], "b" * 64)

    def test_explicit_model_never_substituted(self):
        out = self.sched.schedule({**self.request, "model_digest": "f" * 64},
                                  [fixture_offer(SECRET)], {}, NOW)
        self.assertEqual(out["status"], "no_capacity")

    def test_price_ceiling_and_context_budget_enforced(self):
        out = self.sched.schedule({**self.request, "price_ceiling": 1}, [fixture_offer(SECRET)], {}, NOW)
        self.assertEqual(out["status"], "no_capacity")
        out = self.sched.schedule({**self.request, "context_budget": 2048}, [fixture_offer(SECRET)], {}, NOW)
        self.assertEqual(out["status"], "no_capacity")

    def test_sticky_prefers_session_worker(self):
        other = fixture_offer(SECRET, worker_key="c" * 64, offer_id="offer-2")
        out = self.sched.schedule({**self.request, "session_worker": "c" * 64},
                                  [fixture_offer(SECRET), other], {}, NOW)
        self.assertEqual(out["worker_key"], "c" * 64)

    def test_capacity_full_is_queued_not_failed(self):
        out = self.sched.schedule(self.request, [fixture_offer(SECRET)], {"b" * 64: 2}, NOW)
        self.assertEqual(out["status"], "queued")
        self.assertGreater(out["retry_after_s"], 0)

class JobTest(unittest.TestCase):
    def test_binding_is_deterministic_and_hides_prompts(self):
        request = {**make_request(), "messages": ["SECRET_PROMPT"]}
        a = bind_job(b"salt", request, "prof", "quote", 123, "standard")
        b = bind_job(b"salt", request, "prof", "quote", 123, "standard")
        c = bind_job(b"other-salt", request, "prof", "quote", 123, "standard")
        self.assertEqual(a["job_id"], b["job_id"])
        self.assertNotEqual(a["job_id"], c["job_id"])
        import json
        self.assertNotIn("SECRET_PROMPT", json.dumps(a))

    def test_blank_stream_never_completed(self):
        job = bind_job(b"salt", make_request(), "prof", "quote", 123, "standard")
        with self.assertRaises(ValueError):
            finish(job, "completed", 0)
        self.assertEqual(finish(job, "cancelled", 0)["state"], "cancelled")
        with self.assertRaises(ValueError):
            finish(job, "bogus_state", 1)

class PayRailTest(unittest.TestCase):
    def test_reserve_settle_once_and_refund(self):
        rail = PayRail(SECRET)
        rail.quote("A", "payer", "payee", "usdc", "base", 10, 2_000_000_000)
        self.assertEqual(rail.reserve("A", 10, NOW)["status"], "reserved")
        with self.assertRaises(ValueError):
            rail.reserve("A", 5, NOW)
        self.assertEqual(rail.settle("A")["status"], "settled")
        with self.assertRaises(ValueError):
            rail.settle("A")
        with self.assertRaises(ValueError):
            rail.refund("A", "failed")

    def test_cap_and_duplicate_quote(self):
        rail = PayRail(SECRET)
        rail.quote("B", "payer", "payee", "usdc", "base", 5, 2_000_000_000)
        with self.assertRaises(ValueError):
            rail.reserve("B", 6, NOW)
        with self.assertRaises(ValueError):
            rail.quote("B", "payer", "payee", "usdc", "base", 5, 2_000_000_000)

    def test_require_verified_holds_settlement(self):
        rail = PayRail(SECRET)
        rail.quote("C", "payer", "payee", "usdc", "base", 5, 2_000_000_000, require_verified=True)
        rail.reserve("C", 5, NOW)
        with self.assertRaises(ValueError):
            rail.settle("C")
        rail.mark_verified("C")
        self.assertEqual(rail.settle("C")["status"], "settled")

    def test_refund_on_defined_failure_only(self):
        rail = PayRail(SECRET)
        rail.quote("D", "payer", "payee", "usdc", "base", 5, 2_000_000_000)
        rail.reserve("D", 5, NOW)
        with self.assertRaises(ValueError):
            rail.refund("D", "changed_mind")
        self.assertEqual(rail.refund("D", "failed")["status"], "refunded")
        with self.assertRaises(ValueError):
            rail.refund("D", "failed")

if __name__ == "__main__":
    unittest.main()