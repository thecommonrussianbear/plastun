"""Check Linux process cleanup and proxy restore with an isolated settings backend."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "portable"))
from platform_linux import Job, Proxy

with tempfile.TemporaryDirectory() as temporary:
    directory = Path(temporary)
    with patch.dict(os.environ, {"GSETTINGS_BACKEND": "keyfile",
                                 "XDG_CONFIG_HOME": str(directory / "config")}):
        proxy = Proxy(directory)
        before = proxy.get(proxy.schema, "mode")
        with patch("os.geteuid", return_value=1000):
            proxy.enable(12334)
        assert proxy.get(proxy.schema, "mode") == "'manual'"
        proxy.set(proxy.schema + ".https", "port", "3129")
        proxy.restore()
        assert proxy.get(proxy.schema, "mode") == before
        assert proxy.get(proxy.schema + ".https", "port") == "3129"
        assert not proxy.path.exists()
        proxy.restore()

job = Job()
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
job.add(child)
job.close()
assert child.poll() is not None
print("Linux process groups and isolated proxy restore passed")
