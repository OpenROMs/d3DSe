"""SMDH: the icon and localised titles a 3DS shows on the home menu.

The ExeFS file called ``icon`` is an SMDH blob: a 0x5B80-byte structure with the
same 16 languages the home menu offers, each holding a short title, a long
title and a publisher name as UTF-16LE. d3DSe reads it to answer "what game is
this" without a database, and to name entries when it builds a bundle.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import ImageError

MAGIC = b"SMDH"
LANGUAGES = (
    "Japanese",
    "English",
    "French",
    "German",
    "Italian",
    "Spanish",
    "Simplified Chinese",
    "Korean",
    "Dutch",
    "Portuguese",
    "Russian",
    "Traditional Chinese",
    "Taiwanese",
    "Unknown 13",
    "Unknown 14",
    "Unknown 15",
)
#: Position of each language inside the 16-entry tables.
ENGLISH = 1

TITLES_OFFSET = 0x08
SHORT_LEN = 0x40
LONG_LEN = 0x80
PUBLISHER_LEN = 0x40
ENTRY_CHARS = SHORT_LEN + LONG_LEN + PUBLISHER_LEN
ICON_OFFSET = 0x2040
HEADER_SIZE = 0x5B80


@dataclass(frozen=True)
class LocalisedTitle:
    language: str
    short: str
    long: str
    publisher: str

    def as_dict(self) -> dict:
        return {
            "language": self.language,
            "short": self.short,
            "long": self.long,
            "publisher": self.publisher,
        }


@dataclass(frozen=True)
class Smdh:
    titles: list[LocalisedTitle]
    region_lockout: int
    flags: int
    icon: bytes

    @classmethod
    def parse(cls, data: bytes) -> "Smdh":
        if len(data) < ICON_OFFSET:
            raise ImageError("SMDH is truncated (needs at least 0x2040 bytes)")
        if data[0:4] != MAGIC:
            raise ImageError("SMDH magic not found at offset 0")
        titles: list[LocalisedTitle] = []
        for index, language in enumerate(LANGUAGES):
            start = TITLES_OFFSET + index * ENTRY_CHARS * 2
            short = _decode(data[start : start + SHORT_LEN * 2])
            long = _decode(data[start + SHORT_LEN * 2 : start + (SHORT_LEN + LONG_LEN) * 2])
            publisher = _decode(data[start + (SHORT_LEN + LONG_LEN) * 2 : start + ENTRY_CHARS * 2])
            titles.append(LocalisedTitle(language, short, long, publisher))
        region_lockout = int.from_bytes(data[0x2018:0x201C], "little")
        flags = int.from_bytes(data[0x2024:0x2028], "little")
        return cls(titles, region_lockout, flags, data[ICON_OFFSET:])

    @classmethod
    def from_icon_file(cls, data: bytes) -> "Smdh | None":
        """Parse an ExeFS ``icon`` file, or return ``None`` when it is not SMDH."""
        try:
            return cls.parse(data)
        except ImageError:
            return None

    def title(self, language: int = ENGLISH) -> str:
        """The short title in ``language``, falling back to the first non-empty one."""
        if 0 <= language < len(self.titles) and self.titles[language].short:
            return self.titles[language].short
        for entry in self.titles:
            if entry.short:
                return entry.short
        return ""

    def publisher(self, language: int = ENGLISH) -> str:
        if 0 <= language < len(self.titles) and self.titles[language].publisher:
            return self.titles[language].publisher
        for entry in self.titles:
            if entry.publisher:
                return entry.publisher
        return ""

    def as_dict(self) -> dict:
        return {
            "titles": [entry.as_dict() for entry in self.titles],
            "regionLockout": self.region_lockout,
            "flags": self.flags,
            "iconBytes": len(self.icon),
        }


def _decode(raw: bytes) -> str:
    text = raw.decode("utf-16-le", "replace")
    end = text.find("\x00")
    return (text if end < 0 else text[:end]).strip()
