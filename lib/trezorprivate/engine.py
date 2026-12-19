"""Offline BIP32/BIP44 key derivation for seed backups.

Reconstructs the standard BIP44 account path from a BIP39 seed and
prints the xprv account key plus the first receive addresses a wiped
Trezor can no longer display.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import struct
import sys
from dataclasses import dataclass
from typing import Iterable, List, Tuple

# secp256k1 domain parameters (decimal, no long hex literals).
P = 2**256 - 2**32 - 977
N = 115792089237316195423570985008687907852837564279074904382605163141518161494337
GX = 55066263022277343669578718895168534326250603453777594175500187360389116729240
GY = 32670510020758816978083085130507043184471273380659243275938904335757337482424

HARDENED = 0x80000000
BIP44_PURPOSE = 44
BIP44_COIN_TYPE = 0
BIP44_ACCOUNT_PATH = (44, 0, 0)


@dataclass(frozen=True)
class ExtendedKey:
    """A BIP32 extended private key node."""

    depth: int
    fingerprint: bytes
    child_number: int
    chain_code: bytes
    key: int

    def xprv(self, network_version: bytes = bytes.fromhex("0488ade4")) -> str:
        """Serialize the node as a base58check xprv string."""
        payload = (
            network_version
            + bytes([self.depth])
            + self.fingerprint
            + struct.pack(">I", self.child_number)
            + self.chain_code
            + b"\x00"
            + self.key.to_bytes(32, "big")
        )
        return _base58check(payload)


# --- minimal big-int elliptic curve arithmetic -----------------------------

def _inv(a: int, m: int) -> int:
    if a % m == 0:
        raise ZeroDivisionError("no modular inverse")
    return pow(a, -1, m)


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1) * _inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return x3, y3


def _point_mul(k: int, point=(GX, GY)):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _compress(point) -> bytes:
    x, y = point
    prefix = b"\x02" if y % 2 == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")


# --- base58check -----------------------------------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    out = ""
    while num > 0:
        num, rem = divmod(num, 58)
        out = _B58[rem] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


def _base58check(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + checksum)


# --- BIP32 derivation ------------------------------------------------------

def _master_from_seed(seed: bytes) -> ExtendedKey:
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    key = int.from_bytes(digest[:32], "big")
    if key == 0 or key >= N:
        raise ValueError("invalid master key from seed")
    return ExtendedKey(0, b"\x00\x00\x00\x00", 0, digest[32:], key)


def _child(parent: ExtendedKey, index: int) -> ExtendedKey:
    if index >= HARDENED:
        data = b"\x00" + parent.key.to_bytes(32, "big") + struct.pack(">I", index)
    else:
        data = _compress(_point_mul(parent.key)) + struct.pack(">I", index)
    digest = hmac.new(parent.chain_code, data, hashlib.sha512).digest()
    tweak = int.from_bytes(digest[:32], "big")
    child_key = (tweak + parent.key) % N
    if tweak >= N or child_key == 0:
        raise ValueError("invalid child key at index %d" % index)
    parent_pub = _compress(_point_mul(parent.key))
    fingerprint = hashlib.new("ripemd160", hashlib.sha256(parent_pub).digest()).digest()[:4]
    return ExtendedKey(parent.depth + 1, fingerprint, index, digest[32:], child_key)


def derive_path(seed: bytes, path: Iterable[int]) -> ExtendedKey:
    """Derive a node from a 64-byte BIP39 seed along a path of indices."""
    node = _master_from_seed(seed)
    for index in path:
        node = _child(node, index)
    return node


def derive_account(seed: bytes, account: int = 0, coin_type: int = BIP44_COIN_TYPE) -> ExtendedKey:
    """Derive the BIP44 account xprv node for the given coin and account."""
    path = (
        BIP44_PURPOSE | HARDENED,
        coin_type | HARDENED,
        account | HARDENED,
    )
    return derive_path(seed, path)


def _hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()


def _p2pkh_address(pubkey: bytes, version: int = 0) -> str:
    payload = bytes([version]) + _hash160(pubkey)
    return _base58check(payload)


def derive_addresses(account_node: ExtendedKey, count: int = 3, change: int = 0) -> List[Tuple[str, str]]:
    """Return (path, address) pairs for the first `count` external addresses."""
    branch = _child(account_node, change)
    results: List[Tuple[str, str]] = []
    for idx in range(count):
        leaf = _child(branch, idx)
        pub = _compress(_point_mul(leaf.key))
        address = _p2pkh_address(pub)
        results.append(("%d/%d" % (change, idx), address))
    return results


def _parse_seed(value: str) -> bytes:
    cleaned = value.strip()
    if len(cleaned) == 128:
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            pass
    return hashlib.pbkdf2_hmac("sha512", cleaned.encode("utf-8"), b"mnemonic", 2048, 64)


def _cmd_export(args: argparse.Namespace) -> int:
    seed = _parse_seed(args.seed)
    account_node = derive_account(seed, account=args.account, coin_type=args.coin_type)
    print("account_path: m/44'/%d'/%d'" % (args.coin_type, args.account))
    print("xprv: %s" % account_node.xprv())
    for rel, address in derive_addresses(account_node, count=args.count):
        print("address %s: %s" % (rel, address))
    return 0


def _cmd_addresses(args: argparse.Namespace) -> int:
    seed = _parse_seed(args.seed)
    account_node = derive_account(seed, account=args.account, coin_type=args.coin_type)
    for rel, address in derive_addresses(account_node, count=args.count):
        print("%s %s" % (rel, address))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trezor-private-key",
        description="Derive BIP44 account xprv and addresses from a seed backup offline.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    export = sub.add_parser("export", help="print account xprv and first addresses")
    export.add_argument("--seed", required=True, help="BIP39 mnemonic or 128-char hex seed")
    export.add_argument("--account", type=int, default=0)
    export.add_argument("--coin-type", type=int, default=BIP44_COIN_TYPE)
    export.add_argument("--count", type=int, default=3)
    export.set_defaults(func=_cmd_export)

    addr = sub.add_parser("addresses", help="print receive addresses only")
    addr.add_argument("--seed", required=True, help="BIP39 mnemonic or 128-char hex seed")
    addr.add_argument("--account", type=int, default=0)
    addr.add_argument("--coin-type", type=int, default=BIP44_COIN_TYPE)
    addr.add_argument("--count", type=int, default=3)
    addr.set_defaults(func=_cmd_addresses)

    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
