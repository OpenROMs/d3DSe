"""End-to-end smoke test: build an image, run the real CLIs, verify the bytes.

Run from the repository root: ``python tests/smoke.py``. Used by CI so the
entry-point scripts are exercised as a user would run them, not just imported.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import builders  # noqa: E402


def run(*args: str) -> None:
    print("$", " ".join(args))
    subprocess.run([sys.executable, *args], cwd=ROOT, check=True)


def main() -> int:
    work = ROOT / "smoke"
    work.mkdir(exist_ok=True)
    source = work / "game.3ds"
    keys = work / "aes_keys.txt"
    source.write_bytes(builders.build_ncsd([builders.build_ncch(crypto_method=0x01)]))
    builders.write_keys(keys)

    run("decrypt.py", str(source), "--keys", str(keys))
    run("d3dse.py", "info", str(work / "game.decrypted.3ds"), "--keys", str(keys))
    run("encrypt.py", str(work / "game.decrypted.3ds"), "--keys", str(keys), "--in-place")

    assert source.read_bytes() == (work / "game.decrypted.3ds").read_bytes(), (
        "re-encryption did not restore the original image"
    )
    print("round trip verified")

    missing = subprocess.run(
        [sys.executable, "decrypt.py", str(source), "--keys", str(work / "missing.txt")],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert missing.returncode == 1, "a missing key file must fail"
    assert "aes_keys.txt" in missing.stderr, "the error must say where keys belong"
    print("missing-key failure verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
