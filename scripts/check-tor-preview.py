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
    for name in ("tor-countries.json","tor-samples.json","tor-pass.json","tor-live.json"):
        (folder/name).unlink(missing_ok=True)
    policy=resources.settings(config)
    policy.update(profile_mode="tor",strategy="eco",preview_enabled=True,strict_privacy=False,whitelist=False)
    # The CI network window is bounded. Normal application runs have no
    # country cutoff. The complete sweep is also tested with a local fixture.
    cancel=threading.Event()
    deadline=threading.Timer(480,cancel.set)
    deadline.start()
    try:
        plastun.preview_tor(policy,folder,cancel)
    finally:
        deadline.cancel()
    progress=folder/"tor-pass.json"
    if progress.exists():
        info=json.loads(progress.read_text())
        print("Tor exits checked:",info.get("checked"),"eligible:",info.get("total"))
    if not report.exists():
        raise RuntimeError("The preview did not obtain a verified Tor country")
    rows=json.loads(report.read_text())
    if not isinstance(rows,dict) or not rows or not all(
            len(code)==2 and code.lower() in resources.EXIT_COUNTRY_CODES and type(ms) is int and ms>0 for code,ms in rows.items()):
        raise RuntimeError("No valid fresh Tor country measurements")
    samples=json.loads((folder/"tor-samples.json").read_text())
    if not any(isinstance(row,list) and len(row)>=3 and row[0] in rows and
               type(row[1]) is int and row[1]>0 for row in samples.values()):
        raise RuntimeError("No fresh Tor sample matching the selected exit country")
    assert not (folder/"route.json").exists()
    assert not (plastun.DATA/"proxy-backup.json").exists()
    print("Tor preview without activation succeeded")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as f:
            state="частичный проход, истёк лимит CI" if cancel.is_set() else "проход завершён"
            print(f"Tor · измерено стран {len(rows)} · {state}",file=f)


if __name__=="__main__":main()
