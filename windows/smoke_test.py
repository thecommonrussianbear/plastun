"""Verify Windows APIs and child-process cleanup without external traffic."""

from pathlib import Path
import subprocess
import sys
import tempfile
import time

from platform_win import Job, Proxy, ascii_alias, release_aliases

with tempfile.TemporaryDirectory() as temp:
    unicode_directory = Path(temp) / "кириллица"
    unicode_directory.mkdir()
    (unicode_directory / "marker.txt").write_bytes(b"persistent data")
    alias = ascii_alias(unicode_directory)
    assert str(alias).isascii()
    assert (alias / "marker.txt").read_bytes() == b"persistent data"
    assert ascii_alias(unicode_directory) == alias
    release_aliases()
    assert not alias.exists()

    proxy = Proxy(Path(temp))
    proxy.enable(12334)
    assert proxy.path.is_file()
    proxy.restore()
    assert not proxy.path.exists()
    # A second restore must be harmless.
    proxy.restore()

job = Job()
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
job.add(child)
job.close()
child.wait(timeout=5)
assert child.poll() is not None
print("Registry proxy restore and Windows Job Object cleanup passed")
