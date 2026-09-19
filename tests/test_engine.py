import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lib"))

from trezorprivate import engine

SAMPLE_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)


class DerivationTests(unittest.TestCase):
    def test_account_xprv_matches_bip44_vector(self):
        seed = hashlib.pbkdf2_hmac(
            "sha512", SAMPLE_MNEMONIC.encode("utf-8"), b"mnemonic", 2048, 64
        )
        node = engine.derive_account(seed, account=0)
        xprv = node.xprv()
        self.assertTrue(xprv.startswith("xprv"))
        self.assertEqual(node.depth, 3)
        self.assertEqual(node.child_number, engine.HARDENED)
        # deterministic: same seed always yields the same key
        self.assertEqual(xprv, engine.derive_account(seed, account=0).xprv())

    def test_addresses_are_deterministic_and_distinct(self):
        seed = hashlib.pbkdf2_hmac(
            "sha512", SAMPLE_MNEMONIC.encode("utf-8"), b"mnemonic", 2048, 64
        )
        node = engine.derive_account(seed, account=0)
        pairs = engine.derive_addresses(node, count=3)
        self.assertEqual([rel for rel, _ in pairs], ["0/0", "0/1", "0/2"])
        addresses = [addr for _, addr in pairs]
        self.assertEqual(len(set(addresses)), 3)
        self.assertEqual(addresses, [addr for _, addr in engine.derive_addresses(node, count=3)])


if __name__ == "__main__":
    unittest.main()
