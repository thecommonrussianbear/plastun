"""Validate the production desktop routing matrix without starting a tunnel."""
import itertools
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main(binary, assets):
    windows = os.name == "nt"
    if windows:
        sys.path.insert(0, str(ROOT / "build/windows-package"))
        import plastun
        generate = plastun.core.sing_box_config
    else:
        sys.path.insert(0, str(ROOT / "debian"))
        generate = runpy.run_path(str(ROOT / "debian/run"))["sing_box_config"]
    import resources
    failed = []
    count = 0
    with tempfile.TemporaryDirectory(prefix="Plastun проверка ") as tmp:
        folder = Path(tmp)
        target = folder / "config.json"
        # Verify actual generated rules for both IP families, not just JSON syntax.
        for ipv6, exception in itertools.product((True,False),repeat=2):
            policy=resources.validate_settings({"strict_privacy":True,"allow_lan":True,
                "strict_udp":False,"direct_domains":["direct.example"] if exception else []})
            cfg=generate(999,folder,folder,assets,ipv6=ipv6,policy=policy)
            if windows:
                from types import SimpleNamespace
                plastun.configure_endpoints(cfg,SimpleNamespace(link=folder/"route"),19050)
            route=cfg["route"]
            rules=route["rules"]
            assert route["final"]=="tor" and not any(r.get("outbound")=="profiles" for r in rules)
            reject=rules.index({"network":"udp","action":"reject"})
            assert {"ip_is_private":True,"action":"reject"} in rules
            assert any(":" in ip for r in rules if r.get("outbound")=="tor" for ip in r.get("ip_cidr",[]))
            direct=[r for r in rules if r.get("outbound")=="direct"]
            assert len(direct)==int(exception)
            if exception:
                assert direct[0].get("domain_suffix")==["direct.example"] and rules.index(direct[0])>reject
            dns=cfg["dns"]
            assert dns["rules"][-1]=={"server":"dns-tor"}
            assert any(r.get("tag")=="dns-tor" and r.get("detour")=="tor" for r in dns["servers"])
            target.write_text(json.dumps(cfg),encoding="utf-8")
            subprocess.run([binary,"check","-c",target.name],cwd=folder,check=True,timeout=20)
        print("Strict DNS, UDP, IPv6 and explicit exceptions: 4 configurations passed")
        for mode, strategy, proxy in itertools.product(resources.MODES, resources.STRATEGIES, (True, False)):
            label = f"{mode}/{strategy}/{'proxy' if proxy else 'tun'}"
            count += 1
            try:
                policy = resources.validate_settings({"profile_mode": mode, "strategy": strategy})
                cfg = generate(0 if windows else 999, folder, folder, assets, proxy=proxy, policy=policy)
                if windows:
                    from types import SimpleNamespace
                    plastun.configure_endpoints(cfg, SimpleNamespace(link=folder / "route"), 19050)
                if cfg["route"]["final"] != {"tor":"tor","antidpi":"plastun-stream"}.get(mode,"profiles"):
                    raise ValueError("unexpected default route")
                tags = {o["tag"]:o for o in cfg["outbounds"]}
                udp_assist = [r for r in cfg["route"]["rules"]
                              if r.get("network")=="udp" and r.get("outbound")=="plastun-stream"]
                if mode != "antidpi":
                    assert not udp_assist
                if mode == "antidpi":
                    assert len(udp_assist)==2 and all(r["udp_connect"] for r in udp_assist)
                    assert udp_assist[0]["protocol"]=="quic" and udp_assist[0]["port"]==443
                    assert udp_assist[1]["protocol"]==["stun","plastun-discovery"]
                    blocked=generate(999,folder,folder,assets,proxy=proxy,policy=dict(policy,strict_udp=True))
                    assert not any(r.get("network")=="udp" and r.get("outbound")=="plastun-stream"
                                   for r in blocked["route"]["rules"])
                    assert tags["plastun-stream"]["standalone"] and "profiles" not in tags
                    assert not resources.requires_tor(policy)
                    assert resources.profile_options(policy,folder,True) is None
                elif mode == "tor":
                    assert "plastun-stream" not in tags and "plastun-ss" not in tags
                else:
                    assert tags["profiles"]["assist_tls"] and "plastun-ss" not in tags
                    assert tags["plastun-stream"]["type"]=="plastun-stream"
                    if proxy:
                        preview = resources.preview_config(resources.profile_options(policy,folder,True))
                        target.write_text(json.dumps(preview),encoding="utf-8")
                        subprocess.run([binary,"check","-c",target.name],cwd=folder,check=True,timeout=20)
                if cfg["inbounds"][0]["type"] != ("mixed" if proxy else "tun"):
                    raise ValueError("unexpected inbound")
                target.write_text(json.dumps(cfg), encoding="utf-8")
                subprocess.run([binary, "check", "-c", target.name], cwd=folder, check=True, timeout=20)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                print(f"::error::{label} {error}", flush=True)
                failed.append(label)
    print(f"Validated {count-len(failed)}/{count} desktop configurations")
    if failed or not count:
        raise SystemExit(1)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
