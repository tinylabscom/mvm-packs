"""The auto-enqueue gate admits only a validity-window renewal."""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("window_only", ROOT / "scripts" / "check-window-only-renewal.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

FILES = [gate.DOC, gate.BUNDLE]
OLD = {"schema_version": 1, "sequence": 5, "issued_at": "a", "not_after": "b",
       "revoked_identities": [], "revoked_manifests": ["x", "y"]}


class WindowOnlyTests(unittest.TestCase):
    def new(self, **changes):
        return {**OLD, "sequence": 6, "issued_at": "c", "not_after": "d", **changes}

    def test_window_renewal_passes(self):
        self.assertIsNone(gate.verdict(FILES, OLD, self.new()))

    def test_added_revocation_needs_human(self):
        self.assertIsNotNone(gate.verdict(FILES, OLD, self.new(revoked_manifests=["x", "y", "z"])))

    def test_removed_revocation_needs_human(self):
        self.assertIsNotNone(gate.verdict(FILES, OLD, self.new(revoked_manifests=["x"])))

    def test_reordered_revocations_need_human(self):
        self.assertIsNotNone(gate.verdict(FILES, OLD, self.new(revoked_manifests=["y", "x"])))

    def test_identity_change_needs_human(self):
        self.assertIsNotNone(gate.verdict(FILES, OLD, self.new(revoked_identities=["i"])))

    def test_sequence_must_advance_by_one(self):
        self.assertIsNotNone(gate.verdict(FILES, OLD, self.new(sequence=7)))
        self.assertIsNotNone(gate.verdict(FILES, OLD, self.new(sequence=5)))

    def test_extra_file_needs_human(self):
        self.assertIsNotNone(gate.verdict(FILES + ["index.json"], OLD, self.new()))

    def test_missing_signature_file_needs_human(self):
        self.assertIsNotNone(gate.verdict([gate.DOC], OLD, self.new()))

    def test_new_key_needs_human(self):
        self.assertIsNotNone(gate.verdict(FILES, OLD, self.new(extra=1)))


if __name__ == "__main__":
    unittest.main()
