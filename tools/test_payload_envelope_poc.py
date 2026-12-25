"""Standard test runner needs the isolated, optional cryptography dependency."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from resource_payload_fixture import Binding, Payload, PayloadUnavailable, Store


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "store"
        self.root.mkdir(mode=0o700)
        self.key = AESGCM.generate_key(bit_length=256)
        self.store = Store(self.root, self.key)
        self.binding = Binding("a" * 32, "b" * 32, "0", "2026-12-25T11:00:00Z", "c" * 64)
        self.payload = Payload(
            (b"/usr/bin/true", b"", b"synthetic=%arg\nwith \xff and quote'"),
            b"/isolated fixture \xfe", {b"FIXTURE": b"synthetic value \xfd", b"EMPTY": b""},
        )
        self.record = self.root / (self.binding.token + ".sealed")
        self.marker = self.root / (self.binding.token + ".claimed")

    def test_exact_posix_bytes_after_reopen_and_no_overwrite(self):
        self.store.seal(self.binding, self.payload)
        before = self.record.read_bytes()
        self.assertNotIn(b"synthetic", before)
        self.assertEqual(self.record.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(PayloadUnavailable, "unavailable; hold"):
            self.store.seal(self.binding, replace(self.payload, cwd=b"/different"))
        self.assertEqual(self.record.read_bytes(), before)
        self.assertEqual(Store(self.root, self.key).claim(self.binding), self.payload)
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(PayloadUnavailable):
            Store(self.root, self.key).claim(self.binding)

    def test_wrong_identity_and_key_before_valid_claim(self):
        self.store.seal(self.binding, self.payload)
        for fields in ({"queue": "d" * 32}, {"task_id": "1"},
                       {"created_at": "2026-12-25T11:00:01Z"}, {"config_digest": "e" * 64}):
            with self.subTest(fields=fields), self.assertRaises(PayloadUnavailable):
                self.store.claim(replace(self.binding, **fields))
        with self.assertRaises(PayloadUnavailable):
            Store(self.root, AESGCM.generate_key(bit_length=256)).claim(self.binding)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.store.claim(self.binding), self.payload)

    def test_record_swap_and_tamper_hold(self):
        self.store.seal(self.binding, self.payload)
        original = self.record.read_bytes()
        other = replace(self.binding, token="f" * 32)
        other_record = self.root / (other.token + ".sealed")
        other_record.write_bytes(original)
        other_record.chmod(0o600)
        with self.assertRaises(PayloadUnavailable):
            self.store.claim(other)
        self.record.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        with self.assertRaises(PayloadUnavailable):
            self.store.claim(self.binding)
        self.assertFalse(self.marker.exists())

    def test_modes_symlinks_hardlinks_and_missing_are_not_launchable(self):
        with self.assertRaises(PayloadUnavailable):
            self.store.claim(self.binding)
        self.store.seal(self.binding, self.payload)
        self.root.chmod(0o755)
        with self.assertRaises(PayloadUnavailable):
            self.store.claim(self.binding)
        self.root.chmod(0o700)
        self.record.chmod(0o644)
        with self.assertRaises(PayloadUnavailable):
            self.store.claim(self.binding)
        self.record.chmod(0o600)
        original = self.root / "original"
        os.link(self.record, original)
        with self.assertRaises(PayloadUnavailable):
            self.store.claim(self.binding)
        self.record.unlink()
        self.record.symlink_to(original.name)
        with self.assertRaises(PayloadUnavailable):
            self.store.claim(self.binding)
        self.assertFalse(self.marker.exists())

    def test_validation_and_bound_do_not_publish(self):
        for payload in (replace(self.payload, argv=(b"/usr/bin/true", b"\0")),
                        replace(self.payload, cwd=b"relative"),
                        replace(self.payload, env={b"NOT=KEY": b"value"}),
                        replace(self.payload, argv=(b"/usr/bin/true", b"a" * 262144))):
            with self.subTest(), self.assertRaises(PayloadUnavailable):
                self.store.seal(self.binding, payload)
        with self.assertRaises(PayloadUnavailable):
            self.store.seal(replace(self.binding, token="../bad"), self.payload)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_only_one_concurrent_claim(self):
        self.store.seal(self.binding, self.payload)

        def attempt(_):
            try:
                return Store(self.root, self.key).claim(self.binding) == self.payload
            except PayloadUnavailable:
                return False

        with ThreadPoolExecutor(max_workers=6) as pool:
            self.assertEqual(sum(pool.map(attempt, range(12))), 1)

    def test_claim_fsync_failure_holds_without_retry(self):
        self.store.seal(self.binding, self.payload)
        with patch("resource_payload.os.fsync", side_effect=[None, OSError("fixture")]):
            with self.assertRaisesRegex(PayloadUnavailable, "unavailable; hold"):
                self.store.claim(self.binding)
        self.assertTrue(self.marker.exists())
        with self.assertRaises(PayloadUnavailable):
            self.store.claim(self.binding)


if __name__ == "__main__":
    unittest.main()
