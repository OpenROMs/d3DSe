# d3DSe

A clean, modern Python 3.10+ toolkit for Nintendo 3DS images: `.3ds`, `.cci`,
`.cxi`, `.app`, `.cia` and Azahar ROM bundles (`.bcci`, `.bcxi`, `.bcia`).

It decrypts and re-encrypts, converts between installable and cartridge
formats, takes a decrypted image apart and rebuilds it, trims and pads
cartridges, and merges seed databases.

d3DSe is a reimplementation of the idea behind [b1k/b3DS](https://github.com/b1k/b3DS)
(Python 2.7, `pycrypto`, retail KeyX values baked into the source). It keeps the
useful part — the NCCH key scrambling and section crypto — and drops the part
that made that project awkward to ship: **d3DSe contains no keys at all.**

> **No key material is included, and none ever will be.** d3DSe reads the keys
> you supply from your own `aes_keys.txt`. If you do not have one, the tool tells
> you exactly which line to add and stops.

## Install

```bash
python3 -m pip install -r requirements.txt
```

`pycryptodome` is the only runtime dependency. Python 3.10 or newer.

## Keys

Put your own key file at `~/.3ds/aes_keys.txt` (or point at it with `--keys`, or
set `$D3DSE_KEYS`). The format is one `name = 32 hex characters` line per key:

```ini
slot0x2CKeyX = <32 hex characters>   # required: original NCCH key
slot0x25KeyX = <32 hex characters>   # 7.x images (crypto method 0x01)
slot0x18KeyX = <32 hex characters>   # New3DS 9.3 images (method 0x0A)
slot0x1BKeyX = <32 hex characters>   # New3DS 9.6 images (method 0x0B)
slot0x3DKeyX = <32 hex characters>   # .cia only: console common key
```

Only the slots an image actually needs have to be present; a missing one is
reported with the exact line to add. Names are matched loosely, so
`slot0x2CKeyX`, `keyX_2C` and `keyx 0x2C` are all accepted, and `#` starts a
comment.

Seed-encrypted titles (firmware 9.6+) also need a `seeddb.bin`:

```bash
python3 decrypt.py GAME.3ds --keys ~/.3ds/aes_keys.txt --seeddb seeddb.bin
```

## Use

```bash
# remove the encryption layer (writes GAME.decrypted.3ds)
python3 decrypt.py GAME.3ds

# re-apply it, restoring the original bytes exactly
python3 encrypt.py GAME.decrypted.3ds --in-place

# what is this file?
python3 d3dse.py info GAME.cia

# everything through one command
python3 d3dse.py decrypt GAME.3ds -o GAME-clean.3ds
```

## Convert, inspect and repack

```bash
# a full report: title, publisher, partitions, ExeFS files, RomFS, hash chain
python3 d3dse.py info GAME.3ds
python3 d3dse.py info GAME.3ds --json          # the same report as JSON

# installable <-> cartridge, resizing the result in the same pass if you like
python3 d3dse.py cci-to-cia GAME.3ds -o GAME.cia --strip-update
python3 d3dse.py cia-to-cci GAME.cia -o GAME.3ds --trim

# take a decrypted image apart, edit the tree, put it back together
python3 d3dse.py extract GAME.3ds -o parts/
python3 d3dse.py rebuild parts/ -o GAME-patched.3ds

# drop the 0xFF padding a cartridge dump carries, or put it back
python3 d3dse.py trim   GAME.3ds --out GAME-trimmed.3ds
python3 d3dse.py pad    GAME-trimmed.3ds --out GAME.3ds   # `untrim` is an alias

# one file for Azahar: the base game plus its updates and DLC
python3 d3dse.py bundle GAME.3ds UPDATE.cia DLC.cia -o GAME.bcci
python3 d3dse.py unbundle GAME.bcci -o members/

# combine seeddb.bin files
python3 d3dse.py merge-seeds a.bin b.bin -o seeddb.bin
```

| Command | What it does |
|---------|--------------|
| `info` | describes any image or bundle without changing it (`--json` for machines) |
| `extract` | writes `header.bin`, `exheader.bin`, `exefs/` and `romfs/` per partition |
| `rebuild` | packs an extracted directory back into a hash-correct image |
| `cci-to-cia` | peels off the CBC layer and writes a CIA (`--strip-update` drops the update partition) |
| `cia-to-cci` | rebuilds a cartridge image from a CIA's contents (`--trim` / `--pad` resize it) |
| `trim` / `pad` (`untrim`) | rewrite the trailing cartridge padding |
| `bundle` / `unbundle` | pack or unpack an Azahar ROM bundle |
| `merge-seeds` | union of two or more `seeddb.bin` files, later files winning |

### Rebuilding a RomFS

`extract` writes the RomFS as an ordinary directory tree, and `rebuild` builds
it back from scratch: directory and file metadata tables, the chained hash
buckets and the three IVFC levels are all recomputed. That means a translator
can edit `romfs/` and get an image that boots, instead of one whose hash chain
no longer matches.

### Azahar bundles

`.bcci`, `.bcxi` and `.bcia` (Azahar 2127.0 and newer) are USTAR archives whose
first member is a small `metadata` blob (`bundler`, `date`, `mainfile`),
followed by the base image and any number of CIA files. d3DSe writes the same
three metadata fields Azahar writes and names members the way Azahar expects:
`<16 hex title id> - <title>.cci`, `.cxi` or `.cia`.

Options common to `decrypt` and `encrypt`:

| Option | Meaning |
|--------|---------|
| `--keys PATH` | key file (default `$D3DSE_KEYS`, then `~/.3ds/aes_keys.txt`) |
| `--seeddb PATH` | `seeddb.bin` for seed-encrypted titles |
| `-o, --output PATH` | a file, or a directory to write `<name>.<command>ed<ext>` into |
| `--in-place` | rewrite the input file |
| `--force` | overwrite an existing output |
| `--quiet` | print only the final `result:` line |

Optional values may be empty. `--seeddb ""` and `-o ""` behave as if the option
were absent, and a bare `--seeddb` is accepted, so a wrapper can pass a
substituted field that the user left blank.

`encrypt` also accepts `--crypto-method {0,1,10,11}` (`0x00`, `0x01`, `0x0A`,
`0x0B`) and `--fixed-key`. You normally do not need them: d3DSe leaves the
crypto-method byte alone when decrypting, so `encrypt` restores the original
image without being told what it was. Use the flags when re-encrypting an image
that some other tool decrypted and zeroed the byte.

## What the output looks like

Progress is line-oriented so a wrapper (OpenROM's plugin runner, CI, a GUI log
pane) can show it live. Nothing rewrites the line when stdout is not a terminal:

```
d3DSe 2.0.0 — decrypt
input  : GAME.3ds (1.8 GiB)
output : GAME.decrypted.3ds
keys   : /home/you/.3ds/aes_keys.txt: 0x18X, 0x25X, 0x2CX
NCSD: 4 partition(s), media id 000400000F700000
partition 0: ExHeader: 100%  1.0 KiB / 1.0 KiB
partition 0: RomFS:  40%  240.0 MiB / 600.0 MiB
partition 0: RomFS: 100%  600.0 MiB / 600.0 MiB
partition 0: decrypted (ExHeader 1024 B, ExeFS 1280 B, RomFS 629145600 B, crypto 0x00)
partition 1: skipped (already decrypted)
container: NCSD, 4 partition(s), 3 changed
result: ok -> GAME.decrypted.3ds
```

Exit codes: `0` success (including "nothing to do"), `1` a reported error,
`2` bad usage, `130` interrupted. Errors go to stderr, and a failed run removes
the partial output file it created.

## What it handles

| Container | Notes |
|-----------|-------|
| `.3ds` / `.cci` | NCSD with up to 8 NCCH partitions |
| `.cxi` / `.app` | a single NCCH |
| `.cia` | ticket + TMD + NCCH contents; needs slot 0x3D |
| `.bcci` / `.bcxi` / `.bcia` | Azahar bundle: a base image plus CIA updates and DLC |

Per NCCH, d3DSe transforms the ExHeader, the ExeFS filename table, each ExeFS
file and RomFS, with the key and counter the 3DS itself uses:

* the ExHeader, the ExeFS filename table and the `icon`/`banner` files use KeyX
  slot `0x2C`;
* RomFS and the other ExeFS files (`.code`, `.firm`) use the slot named by the
  crypto method byte (`0x00`→`0x2C`, `0x01`→`0x25`, `0x0A`→`0x18`, `0x0B`→`0x1B`);
* counters are `1` (ExHeader), `2` (ExeFS, plus the file offset in 16-byte
  blocks) and `3` (RomFS), with the title ID as the counter nonce;
* fixed-key (zero-key) titles and the fixed system key are supported, the latter
  via a `fixedSystemKey` line in your key file;
* seed crypto resolves KeyY from `seeddb.bin` and verifies it against the NCCH
  seed hash before touching any data.

## Differences from b3DS

b3DS was the reference for the algorithms; these are the places d3DSe
deliberately does something else:

* **No hardcoded keys.** b3DS embeds retail and dev KeyX values. d3DSe takes
  every key from your file, so a missing key is an error rather than a silent
  wrong answer.
* **`.code` is decrypted with the key the 3DS uses.** b3DS decrypts the whole
  ExeFS with the `0x2C` key and then re-encrypts `.code` with the partition key,
  which leaves `.code` encrypted in a "decrypted" image for 7.x+ titles. d3DSe
  picks the per-file key up front (see the table above), so a decrypted image is
  actually plaintext.
* **Flags are preserved.** Decryption sets only the NoCrypto bit. b3DS also
  zeroes the crypto method, which is why its encryptor has to guess.
* **Both directions are idempotent.** Decrypting twice or encrypting twice is a
  no-op, and a CIA's content layer is detected from its data instead of a flag
  that does not exist.
* **Streaming.** Sections are processed in 1 MiB chunks; a multi-gigabyte image
  never has to fit in memory.

## Tests

```bash
python3 -m pytest -q
```

The suite builds synthetic NCSD/NCCH/CIA images from the format documentation
and asserts that decrypting them reproduces the plaintext byte for byte and that
re-encrypting restores the original byte for byte — across all four crypto
methods, fixed keys, seed crypto and CIA content layers. No Nintendo key
material is used or needed: the tests generate their own keys.

Every path is round-trip tested: decrypt/encrypt byte for byte, CIA to CCI and
back, extract/rebuild with an edited RomFS, and bundle/unbundle. The
`.3ds`/`.cci`/`.cxi` paths are the ones that have also been exercised against
real images; CIA and bundle support is verified against the format
documentation and Azahar's own reader rules.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

d3DSe is an independent implementation and ships no Nintendo code, keys or
assets. You are responsible for using it only with images you own.
