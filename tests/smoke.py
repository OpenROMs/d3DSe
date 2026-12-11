"""End-to-end smoke test: build images, run the real CLIs, verify the bytes.

Run from the repository root: ``python tests/smoke.py``. Used by CI so the
entry-point scripts are exercised as a user would run them, not just imported.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import builders  # noqa: E402

from d3dse import romfs  # noqa: E402

TREE = {"readme.txt": b"hello", "data/blob.bin": b"\x07" * 4096}


def run(*args: str) -> None:
    print("$", " ".join(args))
    subprocess.run([sys.executable, *args], cwd=ROOT, check=True)


def run_expecting_failure(*args: str) -> str:
    print("$", " ".join(args), "(expecting a failure)")
    result = subprocess.run(
        [sys.executable, *args], cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert result.returncode == 1, f"expected exit 1, got {result.returncode}"
    return result.stderr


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

    stderr = run_expecting_failure("decrypt.py", str(source), "--keys", str(work / "missing.txt"))
    assert "aes_keys.txt" in stderr, "the error must say where keys belong"
    print("missing-key failure verified")

    decrypted = work / "plain.3ds"
    decrypted.write_bytes(
        builders.build_ncsd(
            [
                builders.build_ncch(
                    no_crypto=True,
                    exefs_files={".code": b"\x01" * 0x40, "icon": builders.build_smdh()},
                    romfs=romfs.build(TREE),
                )
            ]
        )
    )

    run("d3dse.py", "info", str(decrypted), "--json")
    run("d3dse.py", "extract", str(decrypted), "-o", str(work / "parts"))
    edited = work / "parts" / "partition0" / "romfs" / "readme.txt"
    edited.write_bytes(b"edited by the smoke test")
    run("d3dse.py", "rebuild", str(work / "parts"), "-o", str(work / "rebuilt.3ds"), "--force")
    run("d3dse.py", "extract", str(work / "rebuilt.3ds"), "-o", str(work / "check"))
    assert (work / "check" / "partition0" / "romfs" / "readme.txt").read_bytes() == (
        b"edited by the smoke test"
    ), "the rebuild did not carry the edited RomFS file"
    print("extract/rebuild verified")

    run("d3dse.py", "cci-to-cia", str(decrypted), "-o", str(work / "plain.cia"), "--keys", str(keys))
    run(
        "d3dse.py",
        "cia-to-cci",
        str(work / "plain.cia"),
        "-o",
        str(work / "back.3ds"),
        "--keys",
        str(keys),
    )
    run(
        "d3dse.py",
        "bundle",
        str(decrypted),
        str(work / "plain.cia"),
        "-o",
        str(work / "game.bcci"),
        "--keys",
        str(keys),
    )
    run("d3dse.py", "unbundle", str(work / "game.bcci"), "-o", str(work / "members"))
    assert len(list((work / "members").iterdir())) == 2, "the bundle lost a member"
    print("conversion and bundle verified")

    run("d3dse.py", "trim", str(decrypted), "-o", str(work / "trimmed.3ds"))
    run("d3dse.py", "pad", str(work / "trimmed.3ds"), "--out", str(work / "padded.3ds"))

    first = work / "seeds-a.bin"
    second = work / "seeds-b.bin"
    first.write_bytes(builders.build_seeddb({0x000400000F700100: b"\x01" * 16}))
    second.write_bytes(builders.build_seeddb({0x000400000F700200: b"\x02" * 16}))
    run("d3dse.py", "merge-seeds", str(first), str(second), "-o", str(work / "seeddb.bin"))
    assert (work / "seeddb.bin").stat().st_size == 0x10 + 2 * 0x20
    print("trim/pad and seed merge verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
