"""Build an offline personal-plugin ZIP with a fixed manifest, timestamps and POSIX modes."""

import argparse
import hashlib
import json
import stat
import tempfile
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "anqidock"
MANIFEST = (
    "info.json",
    "icon.png",
    "index.html",
    "anqidock_main.py",
    "install.sh",
    "lifecycle.py",
    "__init__.py",
    "static/app.css",
    "static/app.js",
    "dockcore/public_suffix_list.dat",
    *(
        "dockcore/" + name + ".py"
        for name in "__init__ channel domains guard handoff ledger live local migration pairing panel planning probe rpc snapshot transfer views".split()
    ),
    *(
        "dockcore/idna/" + name
        for name in "__init__.py codec.py compat.py core.py idnadata.py intranges.py package_data.py uts46data.py py.typed LICENSE.md".split()
    ),
)


def build(output=ROOT / "dist/anqidock.zip"):
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    info = json.loads((PLUGIN / "info.json").read_text("utf-8"))
    if info["name"] != "anqidock":
        raise ValueError("invalid plugin name")
    version = info["versions"]
    major, minor, patch = map(int, version.split("."))
    # ZIP timestamps have two-second granularity. Vary them by release so an
    # in-place upgrade also invalidates same-size Python bytecode and HTTP caches.
    stamp = datetime(2026, 1, 1) + timedelta(days=major * 1000 + minor, seconds=2 * patch)
    tmp = output.with_suffix(".zip.part")
    directories = {
        str(path) + "/"
        for filename in MANIFEST
        for path in Path("anqidock", filename).parents
        if str(path) != "."
    }
    with zipfile.ZipFile(tmp, "w") as archive:
        for filename in sorted(
            {d.replace(chr(92), "/") for d in directories} | {"anqidock/" + name for name in MANIFEST}
        ):
            entry = zipfile.ZipInfo(filename, stamp.timetuple()[:6])
            entry.create_system = 3
            if filename.endswith("/"):
                entry.external_attr = ((stat.S_IFDIR | 0o755) << 16) | 16
                data = b""
            else:
                path = ROOT / filename
                if path.resolve() != path or not path.is_file():
                    raise ValueError("unexpected link or missing file in build manifest")
                data = path.read_bytes()
                if filename == "anqidock/index.html":
                    for asset in (b"app.css", b"app.js"):
                        data = data.replace(asset + b'"', asset + b'?v=' + version.encode("ascii") + b'"')
                if filename.endswith(".py"):
                    compile(data, filename, "exec")
                if not filename.endswith(".png"):
                    data = data.replace(b"\r\n", b"\n")
                mode = 0o755 if filename.endswith("install.sh") else 0o644
                entry.external_attr = (stat.S_IFREG | mode) << 16
            # Stored members make the archive independent of the platform's zlib release.
            archive.writestr(entry, data, compress_type=zipfile.ZIP_STORED)
    with zipfile.ZipFile(tmp) as archive:
        if archive.testzip() is not None:
            raise ValueError("ZIP CRC validation failed")
    tmp.replace(output)
    sha = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(".zip.sha256").write_bytes((sha + "  " + output.name + "\n").encode())
    return sha


def verify(output=ROOT / "dist/anqidock.zip"):
    """Rebuild away from the release tree. Never modify the artifact under inspection."""
    output = Path(output)
    with tempfile.TemporaryDirectory(prefix="anqidock-release-check-") as temp:
        expected = Path(temp) / output.name
        sha = build(expected)
        if output.read_bytes() != expected.read_bytes():
            raise ValueError("Plugin ZIP differs from this source revision")
        if (
            output.with_suffix(".zip.sha256").read_bytes()
            != expected.with_suffix(".zip.sha256").read_bytes()
        ):
            raise ValueError("Plugin checksum file does not match the archive")
        return sha


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build or verify the offline AnqiDock plugin")
    parser.add_argument("output", nargs="?", type=Path, default=ROOT / "dist/anqidock.zip")
    parser.add_argument("--check", action="store_true", help="Compare ZIP and checksum to a clean rebuild")
    args = parser.parse_args()
    if args.output.suffix != ".zip":
        parser.error("Choose a .zip file")
    try:
        print((verify if args.check else build)(args.output), "", args.output.name)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
