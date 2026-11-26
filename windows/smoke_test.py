"""Verify Windows APIs and child-process cleanup without external traffic."""

from pathlib import Path
import subprocess
import sys
import tempfile
import time

from platform_win import Job, Proxy

with tempfile.TemporaryDirectory() as temp:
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
