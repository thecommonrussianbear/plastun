"""Integration check using the same staged modules and Tor bundle as a portable app."""
import json
import os
from pathlib import Path
import sys
import threading

sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
import plastun
import resources


def main():
    config=plastun.configure()
    folder=plastun.DATA/"state"/"preview-test"
    folder.mkdir(parents=True,exist_ok=True)
    report=folder/"tor-countries.json"
    report.unlink(missing_ok=True)
    policy=resources.settings(config)
    policy.update(profile_mode="tor",strategy="eco",preview_enabled=True,strict_privacy=False,whitelist=False)
    # The CI network window is bounded. Normal application runs have no
    # country cutoff. The complete sweep is also tested with a local fixture.
    cancel=threading.Event()
    deadline=threading.Timer(220,cancel.set)
    deadline.start()
    try:
        plastun.preview_tor(policy,folder,cancel)
    finally:
        deadline.cancel()
    if not report.exists():
        raise RuntimeError("The preview did not obtain a verified Tor country")
    rows=json.loads(report.read_text())
    assert rows and all(len(code)==2 and isinstance(ms,int) and ms>0 for code,ms in rows.items())
    assert not (folder/"route.json").exists()
    assert not (plastun.DATA/"proxy-backup.json").exists()
    print("Tor preview without activation succeeded")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as f:
            state="частичный проход, истёк лимит CI" if cancel.is_set() else "проход завершён"
            print(f"Tor · измерено стран {len(rows)} · {state}",file=f)


if __name__=="__main__":main()
