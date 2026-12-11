"""List reference command identities. Run on the target and compare stdout to inventory.toml."""

import json
import os
import platform
import re
import stat
import subprocess
from pathlib import Path

SYSTEM = tuple(map(Path, ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib/cargo/bin")))
HELPERS = (Path("/usr/lib"), Path("/usr/libexec"))
RUNNERS = re.compile(
    r"(?:python(?:[23](?:\.\d+)?)?|perl(?:[0-9.]+)?|ruby(?:[0-9.]+)?|node(?:js)?|"
    r"[gmn]?awk|busybox|gdb(?:-multiarch)?|tclsh(?:[0-9.]+)?|gjs|bash|dash|sh|rbash|zsh|ksh|fish|"
    r"watch|screen|tmux|script|xargs|find|env|nice|nohup|timeout|time|git|systemctl|"
    r"systemd-run|run0|machinectl|mkfs(?:\..*)?|mke2fs|mkswap)"
)


def package_files():
    # Match the installed version in this release's Ubuntu archive, using local indexes.
    codename = re.escape(platform.freedesktop_os_release()["VERSION_CODENAME"])
    listing = subprocess.check_output(
        [
            "/usr/bin/apt", "-qq", "-o", "APT::Cmd::Disable-Script-Warning=true",
            "list", f"?narrow(?installed,?origin(^Ubuntu$),?codename(^{codename}$))",
        ],
        text=True,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        timeout=60,
    )
    stock = {
        (entry.split("/", 1)[0], version, arch)
        for entry, version, arch, *_ in (line.split() for line in listing.splitlines())
    }
    if not stock:
        raise ValueError("no installed versions found in the local Ubuntu archive indexes")
    status = Path("/var/lib/dpkg/status").read_text()
    files = {}
    for paragraph in status.split("\n\n"):
        fields = dict(
            line.split(": ", 1)
            for line in paragraph.splitlines()
            if line and not line.startswith(" ") and ": " in line
        )
        if fields.get("Status") != "install ok installed":
            continue
        name = fields["Package"]
        owner = fields if (name, fields["Version"], fields["Architecture"]) in stock else None
        base = Path("/var/lib/dpkg/info")
        manifests = [base / f"{name}.list", base / f"{name}:{fields['Architecture']}.list"]
        manifest = next((p for p in manifests if p.exists()), None)
        if manifest:
            for path in manifest.read_text(errors="surrogateescape").splitlines():
                files[path] = owner
    return files


def main():
    owners = package_files()
    shells = set(Path("/etc/shells").read_text().splitlines())
    paths = {p for folder in SYSTEM if folder.is_dir() for p in folder.iterdir()}
    paths.update(p for folder in HELPERS for p in folder.rglob("*") if not p.is_symlink())
    records = []
    aliases = {}
    for path in sorted(paths):
        try:
            st = path.stat()
            if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
                continue
            resolved = path.resolve(strict=True)
            capability = (
                os.getxattr(path, "security.capability").hex()
                if "security.capability" in os.listxattr(path)
                else ""
            )
        except (FileNotFoundError, PermissionError):
            continue
        package = owners.get(str(resolved))
        if package is None:
            continue
        if path.is_symlink():
            # /bin and /sbin share the link owned under /usr. Dpkg alternatives
            # also create public links that do not appear in a package manifest.
            link = path.parent.resolve() / path.name
            alternative = path.readlink() == Path("/etc/alternatives") / path.name
            if not owners.get(str(link), owners.get(str(path), alternative)):
                continue
            if path.parent in SYSTEM:
                aliases[path] = str(resolved)
        section = package.get("Section", "")
        kinds = []
        if st.st_mode & 0o6000 or capability:
            kinds.append("privilege")
        if str(path) in shells:
            kinds.append("shell")
        if path.parent in SYSTEM and (
            RUNNERS.fullmatch(path.name) or section in {"interpreters", "shells"}
        ):
            kinds.append("program")
        if kinds:
            records.append(
                dict(
                    path=str(path),
                    realpath=str(resolved),
                    kinds=kinds,
                    mode=oct(stat.S_IMODE(st.st_mode)),
                    capability=capability,
                    package=package["Package"],
                    version=package["Version"],
                    section=section,
                )
            )
    # A symlink can have an unrelated basename. Include installed system aliases by identity.
    selected = {row["realpath"]: row for row in records}
    seen = {row["path"] for row in records}
    for path, real in aliases.items():
        if str(path) not in seen and real in selected:
            records.append(dict(selected[real], path=str(path)))
    print("version =", json.dumps(platform.freedesktop_os_release()["VERSION"]))
    for row in sorted(records, key=lambda r: r["path"]):
        print("\n[[program]]")
        for key, value in row.items():
            print(key, "=", json.dumps(value, ensure_ascii=False))


if __name__ == "__main__":
    main()
