"""Cross-platform compatibility checks, run before downloading build dependencies."""
import ast
import json
import re
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[2]
ANDROID=ROOT/"app/src/main"
SRC=ANDROID/"kotlin/app/plastun"


class Contracts(unittest.TestCase):
    def test_same_modes_and_strategies(self):
        kotlin=(SRC/"core/ProxyProfiles.kt").read_text(encoding="utf-8")
        generated=(SRC/"core/SharedPolicy.kt").read_text(encoding="utf-8")
        python=ast.parse((ROOT/"debian/shared_policy.py").read_text(encoding="utf-8"))
        desktop=(ROOT/"debian/resources.py").read_text(encoding="utf-8")
        policy=json.loads((ROOT/"shared/policy.json").read_text(encoding="utf-8"))
        for key,name in (("modes","MODE_LABELS"),("strategies","STRATEGY_LABELS")):
            values=next(ast.literal_eval(n.value) for n in python.body if isinstance(n,ast.Assign)
                        and getattr(n.targets[0],"id",None)==name)
            line=next(line for line in generated.splitlines() if "val "+name+" =" in line)
            pairs=[(k,json.loads(v)) for k,v in re.findall(r'"([a-z0-9]+)" to ("[^"]+")',line)]
            self.assertEqual(pairs,list(policy[name.lower()].items()))
            self.assertEqual(pairs,list(values.items()))
            self.assertEqual(len(set(values.values())),len(values))
            self.assertIn('MODES = (*MODE_LABELS, "antidpi")' if key=="modes" else "STRATEGIES = tuple(STRATEGY_LABELS)",desktop)
            self.assertIn("val "+key+" = SharedPolicy."+name+".keys.toList()",kotlin)

    def test_probes_never_share_main_process(self):
        android="{http://schemas.android.com/apk/res/android}"
        services=ET.parse(ANDROID/"AndroidManifest.xml").findall(".//service")
        probes=[s for s in services if s.get(android+"name","").endswith(("BridgeProbeService","CountryProbeService"))]
        self.assertEqual(len(probes),2)
        self.assertEqual(len({s.get(android+"process") for s in probes}),2)
        for s in probes:
            self.assertEqual(s.get(android+"exported"),"false")
            self.assertNotIn(s.get(android+"process"),[None,":core"])

    def test_resources_and_source_archive(self):
        for p in ANDROID.rglob("*.xml"):ET.parse(p)
        for f in ("gradle/wrapper/gradle-wrapper.jar","native/build-libbox.sh","debian/plastun-preview.service",
                  "scripts/android-preview.sh","scripts/check-tor-preview.py","windows/tui-start.ps1"):
            self.assertGreater((ROOT/f).stat().st_size,0)
        workflow=(ROOT/".github/workflows/build.yml").read_text(encoding="utf-8")
        self.assertIn("  workflow_dispatch:",workflow)
        self.assertNotRegex(workflow,r"(?m)^  (push|pull_request|schedule):")
        self.assertIn("git archive --format=zip",workflow)
