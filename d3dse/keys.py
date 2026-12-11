"""Read the user's own key material from an ``aes_keys.txt`` file.

d3DSe ships no keys. This module only parses what the user supplies and raises
errors that say which line is missing and how to add it.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .errors import KeyFileError, MissingKeyError

DEFAULT_KEYS_PATH = Path.home() / ".3ds" / "aes_keys.txt"

# `slot0x2CKeyX = <32 hex>` and friends, with or without spaces.
_SLOT_FIRST = re.compile(
    r"^(?:slot)?\s*0x([0-9a-f]{2})\s*key\s*([xyn])\s*[=:]\s*([0-9a-f]{32})$",
    re.IGNORECASE,
)
# `keyX_2C = <32 hex>` / `keyx 0x2C = ...`
_KIND_FIRST = re.compile(
    r"^key\s*([xyn])\s*[_-]?\s*(?:0x)?([0-9a-f]{2})\s*[=:]\s*([0-9a-f]{32})$",
    re.IGNORECASE,
)
# `fixedSystemKey = <32 hex>`
_NAMED = re.compile(r"^([a-z][a-z0-9_]*)\s*[=:]\s*([0-9a-f]{32})$", re.IGNORECASE)

_TEMPLATE = """\
The file needs one `name = 32 hex characters` line per key, for example:

    slot0x2CKeyX = <32 hex characters>
    slot0x25KeyX = <32 hex characters>   # only for 7.x images
    slot0x18KeyX = <32 hex characters>   # only for New3DS 9.3 images
    slot0x1BKeyX = <32 hex characters>   # only for New3DS 9.6 images
    slot0x3DKeyX = <32 hex characters>   # only for .cia files
    slot0x3DKeyY = <32 hex characters>   # only for .cia files

Names are matched loosely, so `slot0x2CKeyX`, `keyX_2C` and `keyx 0x2C` all work.
"""


@dataclass
class KeyMaterial:
    """Key slots parsed from a user-supplied key file."""

    entries: dict[tuple[int, str], bytes] = field(default_factory=dict)
    named: dict[str, bytes] = field(default_factory=dict)
    source: Path | None = None
    warnings: list[str] = field(default_factory=list)

    # -- loading ---------------------------------------------------------
    @classmethod
    def load(cls, path: str | os.PathLike[str] | None = None) -> "KeyMaterial":
        candidate = Path(path).expanduser() if path else _default_path()
        if not candidate.is_file():
            raise KeyFileError(
                f"no key file at {candidate}\n\n"
                "d3DSe never ships keys, so you have to supply your own aes_keys.txt.\n"
                "Put it at ~/.3ds/aes_keys.txt, set $D3DSE_KEYS, or pass --keys PATH.\n\n"
                + _TEMPLATE
            )
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise KeyFileError(f"cannot read {candidate}: {exc}") from exc
        return cls.from_text(text, source=candidate)

    @classmethod
    def from_text(cls, text: str, source: Path | None = None) -> "KeyMaterial":
        material = cls(source=source)
        for number, line in enumerate(text.splitlines(), start=1):
            stripped = line.split("#", 1)[0].strip()
            if not stripped:
                continue
            if material._parse_line(stripped):
                continue
            material.warnings.append(f"{_where(source, number)}: not understood: {line.strip()}")
        if not material.entries and not material.named:
            raise KeyFileError(
                f"{source or 'the key text'} contains no usable keys\n\n" + _TEMPLATE
            )
        return material

    def _parse_line(self, line: str) -> bool:
        match = _SLOT_FIRST.match(line)
        if match:
            slot, kind, value = match.groups()
            self.entries[(int(slot, 16), kind.lower())] = bytes.fromhex(value)
            return True
        match = _KIND_FIRST.match(line)
        if match:
            kind, slot, value = match.groups()
            self.entries[(int(slot, 16), kind.lower())] = bytes.fromhex(value)
            return True
        match = _NAMED.match(line)
        if match:
            name, value = match.groups()
            self.named[name.lower()] = bytes.fromhex(value)
            return True
        return False

    # -- lookup ----------------------------------------------------------
    def key_x(self, slot: int) -> bytes | None:
        return self.entries.get((slot, "x"))

    def key_y(self, slot: int) -> bytes | None:
        return self.entries.get((slot, "y"))

    def require_x(self, slot: int, purpose: str) -> bytes:
        found = self.key_x(slot)
        if found is None:
            raise MissingKeyError(
                f"{purpose} needs KeyX for slot 0x{slot:02X}, which is not in {self._source_label()}.\n"
                f"Add a line like: slot0x{slot:02X}KeyX = <32 hex characters>"
            )
        return found

    def require_y(self, slot: int, purpose: str) -> bytes:
        found = self.key_y(slot)
        if found is None:
            raise MissingKeyError(
                f"{purpose} needs KeyY for slot 0x{slot:02X}, which is not in {self._source_label()}.\n"
                f"Add a line like: slot0x{slot:02X}KeyY = <32 hex characters>"
            )
        return found

    def require_named(self, name: str, purpose: str) -> bytes:
        found = self.named.get(name.lower())
        if found is None:
            raise MissingKeyError(
                f"{purpose} needs `{name}`, which is not in {self._source_label()}.\n"
                f"Add a line like: {name} = <32 hex characters>"
            )
        return found

    def describe(self) -> str:
        slots = ", ".join(f"0x{slot:02X}{kind.upper()}" for slot, kind in sorted(self.entries))
        extra = f" ({len(self.named)} named)" if self.named else ""
        return f"{self._source_label()}: {slots}{extra}"

    def _source_label(self) -> str:
        return str(self.source) if self.source else "the supplied key text"


def _default_path() -> Path:
    override = os.environ.get("D3DSE_KEYS")
    return Path(override).expanduser() if override else DEFAULT_KEYS_PATH


def _where(source: Path | None, number: int) -> str:
    return f"{source}:{number}" if source else f"line {number}"


@dataclass
class SeedDb:
    """``seeddb.bin`` — 16-byte seeds keyed by title ID (ctrtool layout)."""

    seeds: dict[int, bytes] = field(default_factory=dict)

    HEADER = 0x10
    ENTRY = 0x20

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> "SeedDb":
        data = Path(path).expanduser().read_bytes()
        return cls.from_bytes(data)

    @classmethod
    def from_bytes(cls, data: bytes) -> "SeedDb":
        if len(data) < cls.HEADER:
            raise KeyFileError("seeddb.bin is shorter than its 0x10-byte header")
        count = int.from_bytes(data[0:4], "little")
        available = (len(data) - cls.HEADER) // cls.ENTRY
        if count > available:
            raise KeyFileError(
                f"seeddb.bin claims {count} seeds but only holds {available}; the file looks truncated"
            )
        seeds: dict[int, bytes] = {}
        for index in range(count):
            start = cls.HEADER + index * cls.ENTRY
            entry = data[start : start + cls.ENTRY]
            title_id = int.from_bytes(entry[0:8], "little")
            seeds[title_id] = entry[8:24]
        return cls(seeds)

    def to_bytes(self) -> bytes:
        """Serialise back to the ctrtool layout, newest seed winning on conflict."""
        out = bytearray(self.HEADER)
        out[0:4] = len(self.seeds).to_bytes(4, "little")
        for title_id in sorted(self.seeds):
            entry = bytearray(self.ENTRY)
            entry[0:8] = title_id.to_bytes(8, "little")
            entry[8:24] = self.seeds[title_id]
            out += entry
        return bytes(out)

    def merged_with(self, other: "SeedDb") -> "SeedDb":
        """Union of two databases; ``other`` wins when a title appears in both."""
        seeds = dict(self.seeds)
        seeds.update(other.seeds)
        return SeedDb(seeds)

    def seed_for(self, verify: bytes, program_id: int) -> bytes:
        """Find the seed whose hash matches the NCCH's seed verify field."""
        candidate = self.seeds.get(program_id)
        if candidate is not None and _seed_matches(candidate, verify, program_id):
            return candidate
        for title_id, seed in self.seeds.items():
            if _seed_matches(seed, verify, program_id):
                return seed
        raise KeyError(program_id)


def _seed_matches(seed: bytes, verify: bytes, program_id: int) -> bool:
    from hashlib import sha256

    digest = sha256(seed + program_id.to_bytes(8, "little")).digest()
    return digest[: len(verify)] == verify
