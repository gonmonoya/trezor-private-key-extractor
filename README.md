# Trezor Private Key Extractor — Export xprv & BIP44 Keys

Recover account-level extended keys and receive addresses from your own seed backup when a device can no longer display them. Derivation runs fully offline against the standard BIP32/BIP44 path, so you can import the resulting xprv into another wallet and check balances without touching the network.

## Download

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | zip | [trezor-private-win-x64.zip](../../releases/latest/download/trezor-private-win-x64.zip) |
| macOS | zip | [trezor-private-macos-universal.zip](../../releases/latest/download/trezor-private-macos-universal.zip) |
| Linux | tar.gz | [trezor-private-linux-x86_64.tar.gz](../../releases/latest/download/trezor-private-linux-x86_64.tar.gz) |

Supports Windows, macOS, and Linux.

## Configuration

No configuration file is required. Every parameter is supplied on the command line:

- `--seed` accepts a BIP39 mnemonic phrase or a 128-character hex seed.
- `--account` selects the BIP44 account index (default `0`).
- `--coin-type` selects the BIP44 coin type (default `0` for Bitcoin).
- `--count` limits how many receive addresses are printed.
- `--path` optionally overrides the derived account path for read-only inspection.

Keep the seed and the printed output on a machine you control; nothing is transmitted anywhere. The binary never writes the mnemonic to disk, and the only file it can create is the optional output file you name explicitly.

## Usage

<img src="docs/images/trezor-private-windows-3398aa.jpg" width="710" alt="Trezor Private Key Extractor — Export xprv & BIP44 Keys Windows">

<details><summary>More screenshots</summary>

<img src="docs/images/trezor-private-linux-08e362.webp" width="650" alt="Trezor Private Key Extractor — Export xprv & BIP44 Keys Linux">

<img src="docs/images/trezor-private-macos-aade65.png" width="690" alt="Trezor Private Key Extractor — Export xprv & BIP44 Keys macOS">

</details>

Run the `export` subcommand to print the account xprv and the first addresses:

```
trezor-private-key export --seed "word word word" --account 0 --count 3
```

Use the `addresses` subcommand when you only need the receive addresses for verification against a block explorer:

```
trezor-private-key addresses --seed "word word word" --account 0 --count 5
```

Both subcommands accept the same flags, so a single invocation can be redirected to a file and compared later. Exit code `0` means the derivation completed, `1` means an argument was rejected, and `2` means the seed could not be parsed.

## Output

![Trezor Private Key Extractor — Export xprv & BIP44 Keys console log](docs/images/trezor-private-view1-a487b3.jpg)

The tool prints the derivation path, the base58check `xprv` account key, and each `change/index` address pair. Compare the addresses against previously recorded balances before importing the xprv into another wallet. Addresses are printed in ascending index order, with the external chain first and the change chain second, so the listing matches what a watch-only wallet shows after import.

## Local Build

```
pyproject.toml
lib/trezorprivate/engine.py
bin/trezor-private-key.py
tests/test_engine.py
```

Run the suite and a syntax check with the standard library only:

```
python3 -m unittest discover -s tests -v
python3 -m compileall -q .
```

The build has no third-party dependencies. The entry point in `bin/trezor-private-key.py` adds `lib` to `sys.path`, so the same tree can be executed directly from a checkout on any platform with Python 3.8 or newer.

## Limitations

- Only standard BIP44 account paths are reconstructed; custom derivation paths are not supported.
- Addresses are legacy P2PKH only; SegWit and Taproot outputs are not generated.
- The mnemonic is not validated against a wordlist, so a typo produces a different seed silently.
- Passphrase-protected seeds are not supported; the derivation assumes an empty passphrase.
- This is an offline recovery aid, not a secure hardware device; protect the seed and the printed keys.
