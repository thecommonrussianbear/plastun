"""Validate the downloaded package set before creating its combined manifest."""
from pathlib import Path
import hashlib
import sys
import zipfile


def check(folder, version, signed):
    base = "plastun-" + version
    expected = {base + "-debug.apk": b"PK", base + "-windows-x64.exe": b"MZ"}
    if signed:
        expected[base + ".apk"] = b"PK"
    for ext, magic in {".deb": b"!<arch>\n", ".AppImage": b"\x7fELF",
                       ".rpm": b"\xed\xab\xee\xdb", ".flatpak": None}.items():
        matches = list(folder.glob("*" + ext))
        if len(matches) != 1:
            raise ValueError(f"Expected one {ext}, got {len(matches)}")
        expected[matches[0].name] = magic
    actual = {entry.name for entry in folder.iterdir()}
    if actual != set(expected):
        raise ValueError(f"Unexpected or missing files: {actual ^ set(expected)}")
    lines = []
    for name, magic in sorted(expected.items()):
        path = folder / name
        if not path.is_file() or path.is_symlink() or any(c in name for c in "\n\r\\"):
            raise ValueError(name)
        with path.open("rb") as stream:
            if not path.stat().st_size or (magic and stream.read(len(magic)) != magic):
                raise ValueError("Invalid package header: " + name)
            stream.seek(0)
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if path.suffix == ".apk":
            with zipfile.ZipFile(path) as apk:
                if "AndroidManifest.xml" not in apk.namelist() or apk.testzip() is not None:
                    raise ValueError("Damaged APK: " + name)
        lines.append(f"{digest}  {name}\n")
    (folder / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")


if __name__ == "__main__":
    check(Path(sys.argv[1]), sys.argv[2], sys.argv[3] == "true")
