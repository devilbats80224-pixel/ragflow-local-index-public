import hashlib
import json
import unittest

from ragbridge.canonical_receipt import attest_transaction
from ragbridge.sequence import digest, select


class CanonicalTransactionTests(unittest.TestCase):
    def setUp(self):
        self.bound = {"z.md": "a"*64, "a.md": "b"*64, "same.md": "c"*64}
        self.current = self.bound | {"z.md": "d"*64, "a.md": "e"*64}
        self.notes = {p: {"before": self.bound[p], "after": self.current[p]}
                      for p in ("z.md", "a.md")}
        self.receipt = {"merged": "a"*40, "exact_head": "b"*40, "notes": self.notes}
        self.plan = self.notes

    def run_attestor(self, *, plan_text=None, verify=True):
        def wire(value):
            return json.dumps(value).encode()
        pw = wire(self.plan) if plan_text is None else plan_text
        rw = wire(self.receipt)
        envelope = (digest(self.bound), digest(self.current), self.receipt['merged'],
                    self.receipt['exact_head'], hashlib.sha256(pw).hexdigest(),
                    hashlib.sha256(rw).hexdigest())
        return attest_transaction(self.bound, self.current, pw, rw,
                                  lambda *args: verify and args == envelope)

    def test_order_is_sealed_plan_not_filename_order(self):
        self.assertEqual([p for p, _, _ in self.run_attestor()], ["z.md", "a.md"])

    def test_reverse_receipt_does_not_prove_plan_order(self):
        self.receipt["notes"] = dict(reversed(tuple(self.notes.items())))
        self.assertIsNone(self.run_attestor())

    def test_unsigned_or_incomplete_or_duplicate_never_selects(self):
        self.assertIsNone(self.run_attestor(verify=False))
        self.assertIsNone(self.run_attestor(plan_text=b'{"z.md":{},"z.md":{}}'))
        self.current["same.md"] = "f"*64
        self.assertIsNone(self.run_attestor())

    def test_selector_keeps_later_change_pending_until_native_proof(self):
        order = self.run_attestor()
        def attest(before, after):
            self.assertEqual((before, after), (digest(self.bound), digest(self.current)))
            return order
        def recheck(after):
            return after == digest(self.current)
        first = select(self.bound, self.current, attest, recheck, lambda *args: False)
        self.assertEqual((first["path"], first["remaining_after_selected"]), ("z.md", 1))
        unknown = select(self.bound, self.current, attest, recheck, lambda *args: None)
        self.assertEqual(unknown["state"], "hold_ambiguous_completion")
        second = select(self.bound, self.current, attest, recheck,
                        lambda _before, _after, path, _old, _new: path == "z.md")
        self.assertEqual((second["path"], second["remaining_after_selected"]), ("a.md", 0))
