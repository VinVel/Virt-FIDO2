"""Create the source archive consumed by fedpkg mockbuild."""

from __future__ import annotations

import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
PREFIX = f"virt-fido2-{VERSION}"
SOURCE = ROOT / f"{PREFIX}.tar.gz"
PATHS = (
    "LICENSE",
    "README.md",
    "main.py",
    "pyproject.toml",
    "packaging/virt-fido2-rpm",
    "src",
    "tests",
    "libs/hid-tools/COPYING",
    "libs/hid-tools/hidtools",
)


def include(member: tarfile.TarInfo) -> tarfile.TarInfo | None:
    parts = Path(member.name).parts
    if (
        member.name.endswith(".pyc")
        or "__pycache__" in parts
        or any(part.endswith(".egg-info") for part in parts)
    ):
        return None
    return member


with tarfile.open(SOURCE, "w:gz") as archive:
    for path in PATHS:
        archive.add(ROOT / path, arcname=f"{PREFIX}/{path}", filter=include)

print(SOURCE)
