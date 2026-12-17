"""Verify the vendored English tldr snapshot and its provenance offline."""

from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import tarfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor" / "tldr"
SNAPSHOT = VENDOR / "pages.tar.gz"
MEMBER_PATH = re.compile(r"pages/(common|linux)/[^/\\]+\.md")
CORPUS_SHA256 = "9533ad67fed189481470458f88ab3f481367d02cdf36ddddc30ce4df9f1cdf71"
LICENSE_SHA256 = "826498c9793c53709035760c33bd6681e48380d34031320447febe675420ef4d"
ATTRIBUTION = (
    "tldr-pages team and contributors",
    "https://github.com/tldr-pages/tldr/tree/5219611e1c9df115b63013f71a06e59dff5c6ff3",
    "Creative Commons Attribution 4.0 International License",
    "https://creativecommons.org/licenses/by/4.0/",
    "nl-shell selected and repackaged pages/common/ and pages/linux/. The page bytes are unchanged.",
)


def _open_archive(path):
    assert path.is_file(), f"missing archive: {path}"
    return tarfile.open(path, "r:gz")


def _validate_archive(path):
    hashes = {}
    counts = Counter()
    with _open_archive(path) as archive:
        for member in archive:
            match = MEMBER_PATH.fullmatch(member.name)
            assert match, f"unexpected member path {member.name!r}"
            assert member.isfile(), f"not a regular file: {member.name!r}"
            assert member.name not in hashes, f"duplicate member: {member.name!r}"
            with archive.extractfile(member) as page:
                hashes[member.name] = sha256(page.read()).hexdigest()
            counts[match[1]] += 1

    assert counts == {"common": 4834, "linux": 2129}
    manifest = b"".join(
        f"{hashes[name]}  {name}\n".encode("utf-8")
        for name in sorted(hashes, key=lambda name: name.encode("utf-8"))
    )
    assert sha256(manifest).hexdigest() == CORPUS_SHA256, "corpus SHA-256 mismatch"


def _write_variant(path, *, change_page_byte=False, extra_member=None):
    with _open_archive(SNAPSHOT) as original, tarfile.open(path, "w:gz") as variant:
        for index, member in enumerate(original):
            with original.extractfile(member) as page:
                data = page.read()
            if change_page_byte and index == 0:
                data = bytes([data[0] ^ 1]) + data[1:]
            variant.addfile(member, BytesIO(data))
        if extra_member is not None:
            member = tarfile.TarInfo(extra_member)
            data = b"# Outside the snapshot\n"
            member.size = len(data)
            variant.addfile(member, BytesIO(data))


def test_vendored_tldr_snapshot():
    _validate_archive(SNAPSHOT)
    assert sha256((VENDOR / "LICENSE.md").read_bytes()).hexdigest() == LICENSE_SHA256

    for record in (VENDOR / "README.md", ROOT / "NOTICE"):
        contents = record.read_text(encoding="utf-8")
        assert "vendor/tldr/pages.tar.gz" in contents, record
        for credit in ATTRIBUTION:
            assert credit in contents, f"{record} is missing {credit!r}"


def test_rejects_changed_page_byte(tmp_path):
    variant = tmp_path / "changed-page.tar.gz"
    _write_variant(variant, change_page_byte=True)
    with pytest.raises(AssertionError, match="corpus SHA-256 mismatch"):
        _validate_archive(variant)


def test_rejects_member_outside_allowed_paths(tmp_path):
    variant = tmp_path / "unexpected-path.tar.gz"
    extra_member = "pages/windows/not-in-snapshot.md"
    _write_variant(variant, extra_member=extra_member)
    with pytest.raises(AssertionError, match=f"unexpected member path {re.escape(repr(extra_member))}"):
        _validate_archive(variant)
