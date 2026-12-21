# tldr snapshot

`vendor/tldr/pages.tar.gz` provides the offline tldr input for the local-reference
harvest in [#23](https://github.com/getwyrd/nl-shell/issues/23). It contains
4,834 English Markdown pages under `pages/common/` and 2,129 under `pages/linux/`.
Each page keeps its upstream path so pages with the same basename remain distinct.

## Attribution

Copyright © 2014—present the tldr-pages team and contributors.

Pinned source revision
https://github.com/tldr-pages/tldr/tree/5219611e1c9df115b63013f71a06e59dff5c6ff3

Creative Commons Attribution 4.0 International License
https://creativecommons.org/licenses/by/4.0/

nl-shell selected and repackaged pages/common/ and pages/linux/. The page bytes are unchanged.
The upstream license is included as [LICENSE.md](LICENSE.md).

## Read from a checkout

Run this example from the repository root. The standard library reads the
selected page directly from the archive.

```python
import tarfile

with tarfile.open("vendor/tldr/pages.tar.gz", "r:gz") as archive:
    with archive.extractfile("pages/common/tar.md") as page:
        markdown = page.read()
```

## Regenerate and verify

Run the following from the repository root with access to the pinned source
tarball. It strips the upstream `tldr-<commit>/` prefix. For each page it hashes
the raw bytes and emits the lowercase SHA-256, two spaces, the relative path,
and an LF. It sorts these entries by the UTF-8 bytes of the path before hashing
the manifest. These digests identify the corpus independently of compression.

```bash
python3 - <<'PY'
from collections import Counter
from gzip import GzipFile
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import tarfile
from urllib.request import urlopen

pin = "5219611e1c9df115b63013f71a06e59dff5c6ff3"
prefix = f"tldr-{pin}/"
with urlopen(f"https://codeload.github.com/tldr-pages/tldr/tar.gz/{pin}", timeout=60) as response:
    source = BytesIO(response.read())
with tarfile.open(fileobj=source, mode="r:gz") as archive:
    pages = {}
    counts = Counter()
    for member in archive:
        if not member.name.startswith(prefix):
            continue
        path = member.name[len(prefix):]
        parts = path.split("/")
        if len(parts) != 3 or parts[0] != "pages" or parts[1] not in {"common", "linux"}:
            continue
        assert member.isfile() and path.endswith(".md") and path not in pages
        pages[path] = archive.extractfile(member).read()
        counts[parts[1]] += 1
    license_bytes = archive.extractfile(prefix + "LICENSE.md").read()

paths = sorted(pages, key=lambda path: path.encode("utf-8"))
manifest = b"".join(
    f"{sha256(pages[path]).hexdigest()}  {path}\n".encode("utf-8") for path in paths
)
assert counts == {"common": 4834, "linux": 2129}
assert sha256(manifest).hexdigest() == "9533ad67fed189481470458f88ab3f481367d02cdf36ddddc30ce4df9f1cdf71"
assert sha256(license_bytes).hexdigest() == "826498c9793c53709035760c33bd6681e48380d34031320447febe675420ef4d"

destination = Path("vendor/tldr")
destination.mkdir(parents=True, exist_ok=True)
with (destination / "pages.tar.gz").open("wb") as compressed:
    with GzipFile(filename="", mode="wb", fileobj=compressed, mtime=0) as stream:
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for path in paths:
                member = tarfile.TarInfo(path)
                member.size = len(pages[path])
                archive.addfile(member, BytesIO(pages[path]))
(destination / "LICENSE.md").write_bytes(license_bytes)
PY
```
