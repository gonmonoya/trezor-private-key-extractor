"""Offline BIP32/BIP44 key derivation for seed backups.

Reconstructs the standard BIP44 account path from a BIP39 seed and
prints the xprv account key plus the first receive addresses a wiped
Trezor can no longer display.
"""

from __future__ import annotations

import argparse
