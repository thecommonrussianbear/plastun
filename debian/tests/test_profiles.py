import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
import settings_ui
import resources


class ProfileTests(unittest.TestCase):
    def test_manual_only_country_still_offers_vpn(self):
        stats={"DE":{"_manual:vless":22}}
        self.assertEqual(settings_ui.connection_types(stats,"de")[-1],("manual","VPN"))
        self.assertEqual(list(dict(settings_ui.protocols(stats,"de"))),["manual"])
        stats["DE"]["hysteria2"]=45
        self.assertEqual(settings_ui.connection_types(stats,"de")[2:],[("auto","VPN")])
        self.assertFalse(settings_ui.accepts("auto","vmess"))
        self.assertFalse(settings_ui.accepts("manual","_manual:ss"))

    def test_limited_transfer(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder/"route.json").write_text(json.dumps(dict(Protocol="vless",Limited=True,Country="US",MS=3878,IP="192.0.2.1")))
            self.assertTrue(resources.profile_status(folder).startswith("Ограниченное соединение · VLESS"))

    def test_retired_cache_is_not_an_active_vpn(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for proto in ("shadowsocks","vmess","trojan"):
                row=dict(ID="old",Protocol=proto,Country="US",MS=135,IP="192.0.2.1")
                (folder/"route.json").write_text(json.dumps(row))
                (folder/"routes.json").write_text(json.dumps({"Servers":[row]}))
                self.assertNotIn(" | IP ",resources.profile_status(folder))
                self.assertEqual([],settings_ui.read_report(folder)["Servers"])

    def test_country_filter_keeps_recent_measurements_only(self):
        from test_run import run
        from contextlib import nullcontext
        from threading import Event
        import time
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            now=int(time.time())
            history={"1"*40:["DE",90,now],"2"*40:["NL",80,now-1801],
                     "3"*40:["GB",45,now,"miss"],"4"*40:["DE",55,now]}
            (folder/"tor-samples.json").write_text(json.dumps(history))
            with patch.object(run,"tor_trace",return_value=("AU",32)):
                ranked=run.country_sweep({"AU":["A"*40]},None,lambda:nullcontext(lambda _:None),Event(),folder)
            self.assertEqual(ranked,["A"*40])
            self.assertEqual(json.loads((folder/"tor-countries.json").read_text()),{"AU":32,"DE":55})

    def test_empty_cache_preview_and_connection_use_same_starter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            starter=root/"whitelist-vless.txt"
            starter.write_text("vless://id@example.org:443")
            policy=resources.validate_settings({})
            with patch.object(resources,"PACKAGED",root):
                for preview in (True,False):
                    def config(**extra):
                        return resources.profile_options(dict(policy,**extra),root/"empty",preview,
                            packaged=None if preview else root)
                    self.assertEqual(Path(config()["starter"]),starter.resolve())
                    self.assertNotIn("starter",config(strategy="private"))
                    self.assertNotIn("starter",config(profile_mode="manual"))
                    self.assertIsNone(config(profile_mode="tor"))
                starter.unlink()
                self.assertNotIn("starter",resources.profile_options(policy,root,True))

    def test_search_by_code_and_russian_name(self):
        from unittest.mock import MagicMock
        for query in ("au","АвстрАл"):
            screen=MagicMock()
            screen.getmaxyx.return_value=(24,80)
            screen.get_wch.side_effect=[*query,"\n"]
            index=settings_ui.choose(screen,"Страна",["Авто","DE Германия","AU Австралия"],search=True)
            self.assertEqual(index,2)

    def test_profile_progress_before_first_route(self):
        import time
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def show(total,age=0):
                (root/"progress.json").write_text(json.dumps(dict(At=time.time()-age,Checked=0,Total=total)))
                return resources.profile_status(root)
            self.assertEqual("Проверено 0/9 · Работают 0 · Стран 0 · Ошибок 0",show(9))
            self.assertIn("Нет серверов",show(0))
            self.assertEqual("Подключение…",show(0,200))
            (root/"progress.json").write_text(json.dumps(dict(At=time.time(),Checked=0,Total=0,Loading=True)))
            self.assertEqual("Загрузка списков VPN…", resources.profile_status(root))
            data = dict(At=time.time(), Checked=8, Total=1612, Working=3, Countries=2, Failed=3, Unstable=2, Unknown=1)
            (root/"progress.json").write_text(json.dumps(data))
            self.assertEqual("Проверено 8/1612 · Работают 3 · Стран 2 · Ошибок 3 · Перепроверка 2 · Без страны · 1",
                             resources.profile_status(root))
            data.update(Checked=6, Unstable=0)
            self.assertNotIn("Перепроверка", resources.progress_text(data))

    def test_sweep_unknown_country(self):
        data=dict(Checked=8,Total=1612,Working=3,Countries=2,Failed=5,Unknown=1)
        self.assertEqual("Проверено 8/1612 · Работают 3 · Стран 2 · Ошибок 5 · Без страны · 1",resources.progress_text(data))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            local=root/"resources/tor/geoip"
            local.parent.mkdir(parents=True)
            local.write_text("1,5,US")
            for preview in [True,False]:
                opts=resources.profile_options({"profile_mode":"auto"},root/"profiles",preview,packaged=root/"bundle")
                self.assertEqual(Path(opts["geoip"]),local)
                self.assertEqual(Path(opts["geoip6"]),root/"bundle/tor/geoip6")

    def test_recovery_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"route.json").write_text('{"Protocol":"","Recovering":true}')
            self.assertEqual("Восстановление соединения",resources.profile_status(root))

    def test_connected_sweep_progress(self):
        import time
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"progress.json").write_text(json.dumps(dict(At=time.time()-1,Pass=2,Checked=12,Total=32,Working=9,Unstable=3)))
            for code in ("PL","AU"):
                (root/"route.json").write_text(json.dumps(dict(Protocol="vless",Country=code,IP="192.0.2.1",MS=10)))
                status=resources.profile_status(root)
                self.assertIn(code,status)
                self.assertIn("Обход №2 · Проверено 12/32 · Работают 9 · Стран 0 · Ошибок 0 · Перепроверка 3",status)

    def test_default_and_strict(self):
        policy=resources.validate_settings({})
        self.assertEqual("auto",policy["profile_mode"])
        self.assertFalse(resources.requires_tor(policy))
        self.assertFalse(resources.tor_optional(policy))
        self.assertEqual("auto",resources.validate_settings({"profile_mode":"mixed"})["profile_mode"])
        policy["profile_mode"]="mixed"
        self.assertFalse(policy["fixed_exit"])
        self.assertTrue(resources.tor_optional(policy))
        policy["applications"]={"/bin/example":"tor"}
        self.assertFalse(resources.tor_optional(policy))
        policy["strict_privacy"]=True
        self.assertIsNone(resources.profile_options(policy,Path(".")))
        self.assertIsNone(resources.profile_options(policy,Path("."),True))
        with self.assertRaises(ValueError):resources.public_archive(Path("."),policy)

    def test_measured_pairs(self):
        data={"AU":{"tor":70,"vless":0},"DE":{"vless":130},"NL":{"unknown":2}}
        self.assertEqual(set(dict(settings_ui.countries(data,"vless"))),{"","de"})
        self.assertEqual(settings_ui.connection_types({},""),[("tor","Tor"),("antidpi","Anti-DPI"),("auto","VPN")])
        self.assertEqual(settings_ui.connection_types(data,"au"),[("tor","Tor"),("antidpi","Anti-DPI")])
        self.assertEqual(settings_ui.connection_types(data,"de"),[("tor","Tor"),("antidpi","Anti-DPI"),("auto","VPN")])
        self.assertEqual(len(settings_ui.countries({},"tor")),1+len(settings_ui.EXIT_COUNTRY_NAMES))
        speeds={"DE":{"vless":12,"_speed:vless":1300},"AU":{"hysteria2":91,"_speed:hysteria2":2400,"vless":45,"_speed:vless":950}}
        rows=settings_ui.countries(speeds,"auto")
        self.assertEqual(rows[1][0],"au")
        self.assertIn("2,40 Мбит/с · HYSTERIA2 91 мс",rows[1][1])
        self.assertIn("vless",dict(settings_ui.protocols(data,"de")))
        self.assertNotIn("tor",dict(settings_ui.protocols(data,"au")))
        self.assertEqual(set(dict(settings_ui.mode_choices(data,"au"))),{"tor"})
        self.assertEqual(set(dict(settings_ui.mode_choices({},""))),set())
        for protocol in settings_ui.PROTOCOLS:
            stats={"AU":{protocol:42}}
            self.assertIn(protocol,dict(settings_ui.mode_choices(stats,"au")))
            self.assertNotIn(protocol,dict(settings_ui.mode_choices(stats,"de")))
            self.assertEqual(settings_ui.countries(stats,protocol)[1][0],"au")
            self.assertNotIn("manual",dict(settings_ui.mode_choices(stats,"au")))
        data["AU"]["_manual:vless"]=20
        self.assertIn("manual",dict(settings_ui.mode_choices(data,"au")))
        self.assertNotIn("vless",dict(settings_ui.mode_choices(data,"au")))
        data["AU"]["vless"]=20
        self.assertIn("vless",dict(settings_ui.mode_choices(data,"AU")))
        self.assertEqual(list(dict(settings_ui.countries(data,"vless"))),["","au","de"])

    def test_confirmed_personal_cleanup(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            path=folder/"sources.json"
            bad="hy2://pw@host:443"
            keep="sub+https://example.org"
            path.write_text(json.dumps({"proxy_links":[bad+"#label",keep]}))
            marker=folder/"removed-personal.json"
            marker.write_text(json.dumps({hashlib.sha256(bad.encode()).hexdigest():True}))
            settings_ui.prune_personal(path,folder)
            self.assertEqual([keep],resources.settings(path)["proxy_links"])
            self.assertFalse(marker.exists())

    def test_ranking(self):
        items=settings_ui.countries({"DE":{"hysteria2":50,"socks":1},"NL":{"vless":38}},"mixed")
        self.assertEqual([x[0] for x in items[:3]],["","nl","de"])
        self.assertNotIn("SOCKS",items[2][1])
        self.assertIn("VLESS 38",items[1][1])

    def test_zip(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/"lists.zip"
            with zipfile.ZipFile(path,"w") as z:z.writestr("all.txt","hy2://pw@test.example:8080\n"*2)
            self.assertEqual(resources.import_zip(path),["hy2://pw@test.example:8080"])
            with zipfile.ZipFile(path,"w") as z:z.writestr("../all.txt","x")
            with self.assertRaises(ValueError):resources.import_zip(path)

    @unittest.skipUnless(hasattr(__import__("os"),"fchown"),"Linux system service")
    def test_system_import_publishes_only_public_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            cfg=resources.validate_settings({"proxy_links":["hy2://personal@host:443"],
                "imported_links":["hy2://shared@host:443"]})
            sentinel=folder/"untouched"
            sentinel.write_text("unchanged")
            result=folder/"import-next.json"
            result.symlink_to(sentinel)
            settings_ui.notify_import(folder,cfg,system=True)
            self.assertEqual("unchanged",sentinel.read_text())
            self.assertEqual(json.loads(result.read_text()),cfg["imported_links"])
            self.assertEqual(0o600,result.stat().st_mode & 0o777)
            result.unlink()
            cfg["strict_privacy"]=True
            settings_ui.notify_import(folder,cfg,system=True)
            self.assertFalse(result.exists())

    def test_additive(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/"config"
            settings_ui.write_value(path,"proxy_links",[],["sub+https://example.net/feed"])
            settings_ui.write_value(path,"imported_links",[],["hy2://test@example.org:1234"])
            policy=resources.settings(path)
            opts=resources.profile_options(policy,path.parent)
            self.assertEqual(opts["mode"],"auto")
            self.assertTrue(opts["links"] and opts["imported"])

    @patch("http.client.HTTPSConnection")
    def test_version(self,conn):
        response=conn.return_value.getresponse.return_value
        response.status=200
        response.read.return_value=json.dumps(dict(tag_name="v99.1.2",draft=False,prerelease=False,html_url="https://example.com")).encode()
        self.assertEqual(settings_ui.latest(),"https://github.com/thecommonrussianbear/plastun/releases/tag/v99.1.2")
        conn.assert_called_with("api.github.com", timeout=8)
        self.assertEqual(conn.return_value.request.call_args.args[:2],
                         ("GET","/repos/thecommonrussianbear/plastun/releases/latest"))
        response.read.return_value=b'{"tag_name":"v1.0.0/other"}'
        with self.assertRaises(ValueError):settings_ui.latest()

    def test_versions_match_android_and_local_deb(self):
        parts=settings_ui.version_parts
        self.assertEqual(parts("1.0.0~dev"),parts("1.0.0-dev"))
        self.assertLess(parts("1.0.0-dev"),parts("v1.0.0",release=True))
        self.assertLess(parts("1.9.9"),parts("v1.10.0",release=True))
        for version in ("0.4.11-reality.68","0.4.11~reality.68"):
            self.assertLess(parts("v0.4.10",release=True),parts(version))
            self.assertLess(parts(version),parts("v0.4.11",release=True))
            with self.assertRaises(ValueError):parts("v"+version,release=True)
        for tag in ("v1.0.0/../../","v2.0.1-dev","v01.1.1","v1.0","1.0.0",None):
            with self.assertRaises(ValueError):parts(tag,release=True)

    def test_pin_replaces_only_previous_pin(self):
        rules=["pin:tor","favorite:aaaaaaaaaaaaaaaa","block:bbbbbbbbbbbbbbbb"]
        selected=settings_ui.change_rule(rules,"bbbbbbbbbbbbbbbb","pin")
        self.assertEqual(selected,["favorite:aaaaaaaaaaaaaaaa","pin:bbbbbbbbbbbbbbbb"])
        self.assertEqual(settings_ui.change_rule(selected,"bbbbbbbbbbbbbbbb","reset"),["favorite:aaaaaaaaaaaaaaaa"])

    def test_watch_and_manual_refresh(self):
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t)
            policy=resources.validate_settings({"refresh_minutes":15})
            preview=resources.profile_options(policy,folder,True)
            self.assertEqual((True,True,15),(preview["watch"],preview["preview"],preview["interval"]))
            self.assertFalse(resources.profile_options(policy,folder)["watch"])
            ui=settings_ui.Profiles(folder/"unused",folder)
            ui.policy=policy
            ui.system=False
            self.assertIn("запрошено",ui.handle(None,ord("r")))
            self.assertTrue((folder/"refresh").exists())
            policy["preview_enabled"]=False
            self.assertIsNone(resources.profile_options(policy,folder,True))
            self.assertIsNotNone(resources.profile_options(policy,folder))

    def test_report_missing_or_invalid(self):
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t)
            self.assertEqual(settings_ui.read_report(folder),{})
            (folder/"routes.json").write_text("{")
            self.assertEqual(settings_ui.read_report(folder),{})

    def test_untruncated_private_link(self):
        from unittest.mock import MagicMock
        screen=MagicMock()
        screen.getmaxyx.return_value=(20,60)
        uri="vless://example@"+"a"*1200
        screen.get_wch.side_effect=iter(uri+"\n")
        self.assertEqual(settings_ui.input_line(screen,True),uri)
        self.assertNotIn("example",str(screen.addnstr.call_args_list))
        screen.timeout.assert_called_with(200)

    def test_preview_tor_isolated_measured_location(self):
        from test_run import run
        from threading import Event
        from unittest.mock import MagicMock
        import io
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            policy=resources.validate_settings({"profile_mode":"tor","exit_country":"de","custom_only":True})
            bridges=folder/"bridges.txt"
            bridges.write_text("192.0.2.10:9001\n")
            proc=MagicMock()
            proc.returncode=0
            proc.poll.return_value=0
            proc.stdout=io.BytesIO(b"loc=NL\nip=1.1.1.1\n")
            def simulate(group,cancel,runtime,start,render,tcp_loopback,benchmark):
                self.assertTrue(tcp_loopback)
                text=render(folder,group,["SocksPort auto IsolateSOCKSAuth"])
                self.assertIn("ExitNodes {de}",text)
                self.assertIn("Bridge 192.0.2.10:9001",text)
                from contextlib import contextmanager
                from test_exit_pin import row
                @contextmanager
                def control():
                    yield lambda cmd:row(1) if cmd=="GETINFO ns/all" else "OK"
                return benchmark("socks5h://127.0.0.1:17501",control)
            geo=folder/"geoip"
            geo.write_text("0,10,DE\n")
            with patch.object(run,"cache_file",return_value=geo),patch.object(run,"probe_bridge",side_effect=simulate),patch.object(run.subprocess,"Popen",return_value=proc):
                run.tor_preview(policy,folder,bridges,Event())
            self.assertFalse((folder/"route.json").exists())
            rows=settings_ui.merge_tor({"NL":{"vless":30}},folder)
            self.assertEqual(rows["NL"]["vless"],30)
            self.assertGreater(rows["NL"]["tor"],0)
            self.assertNotIn("DE",rows)

    @unittest.skipUnless(os.environ.get("PLASTUN_TEST_TOR"),"Tor executable unavailable")
    def test_real_tor_preview_control_and_geoip(self):
        import subprocess,time
        from test_run import run
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            (root/"geoip").write_text("0,4294967295,DE\n")
            rc=root/"torrc"
            rc.write_text("DisableNetwork 1\nControlPort auto\nCookieAuthentication 1\n"+
                "".join(f'{key} "{path.as_posix()}"\n' for key,path in (
                    ("DataDirectory",root),("ControlPortWriteToFile",root/"port"),
                    ("CookieAuthFile",root/"cookie"),("GeoIPFile",root/"geoip"))))
            child=subprocess.Popen([os.environ["PLASTUN_TEST_TOR"],"--defaults-torrc",
                os.devnull,"-f",str(rc)],stdout=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    if (root/"cookie").exists() and (root/"port").exists():break
                    self.assertIsNone(child.poll())
                    time.sleep(.05)
                port=int((root/"port").read_text().strip().rsplit(":",1)[1])
                def control():return run.tor_control(root/"cookie",("127.0.0.1",port))
                with control() as cmd:
                    cmd("SETCONF ExitNodes=$"+"A"*40)
                self.assertEqual("DE",run.exit_country(control,"8.8.8.8",compact=True))
            finally:
                child.terminate()
                child.wait(timeout=5)

    def test_preview_recovers_after_two_bridge_failures(self):
        from test_run import run
        from threading import Event
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            bridges=folder/"bridges.txt"
            bridges.write_text("".join(f"192.0.2.{i}:443\n" for i in range(1,38)))
            policy=resources.validate_settings({"profile_mode":"tor","custom_only":True})
            with patch.object(run,"probe_bridge",side_effect=[OSError(),None,True]) as probe:
                run.tor_preview(policy,folder,bridges,Event())
            self.assertEqual(3,probe.call_count)

    def test_verified_exit_uses_same_credentials_and_local_geoip(self):
        from test_run import run
        from contextlib import nullcontext
        from unittest.mock import Mock
        control=Mock(return_value="ip-to-country/8.8.8.8=de")
        proxy="socks5h://127.0.0.1:9001"
        with patch.object(run,"exit_ip",return_value="8.8.8.8") as fetch:
            code,ms=run.verified_exit_trace(proxy,lambda:nullcontext(control),"sample")
            self.assertEqual("DE",code)
            self.assertGreater(ms,0)
            fetch.assert_called_once_with(proxy,credentials="sample:check")
            control.assert_called_once_with("GETINFO ip-to-country/8.8.8.8")
            control.return_value="ip-to-country/8.8.8.8=??"
            self.assertIsNone(run.verified_exit_trace(proxy,lambda:nullcontext(control),"sample"))
            fetch.return_value="127.0.0.1"
            self.assertIsNone(run.verified_exit_trace(proxy,lambda:nullcontext(control),"sample"))

    def test_preview_tor_privacy(self):
        from test_run import run
        from threading import Event
        for args in ({"strict_privacy":True},{"preview_enabled":False},{"profile_mode":"vless"},{"whitelist":True}):
            policy=resources.validate_settings(args)
            self.assertFalse(resources.tor_preview_allowed(policy))
            with patch.object(run,"probe_bridge") as probe:
                run.tor_preview(policy,Path("."),Path("not-used"),Event())
                probe.assert_not_called()

    def test_tor_samples_expire(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            target=folder/"tor-countries.json"
            target.write_text('{"DE":201}')
            os.utime(target,(100,100))
            self.assertEqual(settings_ui.merge_tor({},folder),{})

    def test_all_fingerprints_interleave_and_select_late_winner(self):
        from test_run import run
        from contextlib import contextmanager
        from unittest.mock import MagicMock
        groups={code:[f"{i:040X}",f"{i+100:040X}"] for i,code in enumerate(sorted(resources.EXIT_COUNTRY_CODES)[:60],1)}
        active=[]
        @contextmanager
        def control():
            yield lambda cmd:active.append(cmd.split("$")[1])
        def trace(socks,cancel,identity):
            index=int(active[-1],16)
            return list(groups)[(index-1)%100],200-index
        cancel=MagicMock()
        cancel.is_set.return_value=False
        cancel.wait.return_value=False
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(run,"tor_trace",side_effect=trace):
                ranked=run.country_sweep(groups,"isolated",control,cancel,Path(tmp),eco=True)
            self.assertEqual(120,len(active))
            self.assertEqual(len(set(active)),len(active))
            self.assertEqual(set(active[:60]),{v[0] for v in groups.values()})
            self.assertEqual(f"{160:040X}",ranked[0])
            active.clear()
            with patch.object(run,"tor_trace",return_value=None):
                run.country_sweep(groups,"isolated",control,cancel,Path(tmp))
            self.assertEqual({relay for group in groups.values() for relay in group},set(active))

    def test_last_country_advances_to_throughput_test(self):
        from test_run import run
        from unittest.mock import Mock
        from threading import Event
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            pin=run.ExitPin(root,root/"geo", "",False)
            checks=Mock(active_batch=("test",),cancel=Event(),policy=resources.validate_settings({"exit_probe_count":3}))
            run.configure_exit_tests(pin,checks,root,Mock(),Mock())
            relays=[f"{i:040X}" for i in range(1,61)]
            pin.scan={code:[relay] for code,relay in zip(sorted(resources.EXIT_COUNTRY_CODES),relays)}
            from contextlib import contextmanager
            from unittest.mock import MagicMock
            checks.cancel=MagicMock()
            checks.cancel.is_set.return_value=checks.cancel.wait.return_value=False
            @contextmanager
            def control():
                yield lambda cmd:None
            def probe(*args,benchmark,**kwargs):
                return benchmark("isolated",control)
            trace=[(code,100) for code in pin.scan]
            with patch.object(run,"probe_bridge",side_effect=probe),patch.object(run,"tor_trace",side_effect=trace),patch.object(run,"download_times",side_effect=[[i]*3 for i in range(60,0,-1)]) as deep:
                best=pin.test(relays,lambda text:None,None)
                self.assertEqual(best,relays[:1])
                self.assertTrue(pin.scan_pending)
                best=pin.test(relays,lambda text:None,None)
                self.assertEqual(best,relays[1:2])
                run.country_sweep(pin.scan,"isolated",control,checks.cancel,pin.scan_folder,measured=[])
                self.assertEqual(deep.call_count,60)
                self.assertEqual(len(json.loads((pin.scan_folder/"tor-samples.json").read_text())),60)

    def test_recheck_fastest_recent_exit_on_connect(self):
        from test_run import run
        from contextlib import nullcontext
        from unittest.mock import MagicMock
        import time
        cancel=MagicMock()
        cancel.is_set.return_value=cancel.wait.return_value=False
        ids=[f"{i:040X}" for i in range(1,5)]
        now=int(time.time())
        rows={id:["DE",50,now,[t]*3] for id,t in zip(ids,[1,.01,.02,.1])}
        rows[ids[1]][2]-=1900
        rows[ids[2]][3]=[0]*3
        measured=[]
        with tempfile.TemporaryDirectory() as tmp,patch.object(run,"tor_trace",return_value=("DE",45)),patch.object(run,"download_times",return_value=[.2]*3):
            folder=Path(tmp)
            (folder/"tor-samples.json").write_text(json.dumps(rows))
            (folder/"tor-pass.json").write_text(json.dumps({"done":{ids[-1]:"DE"}}))
            run.country_sweep({"DE":ids},None,lambda:nullcontext(lambda cmd:None),cancel,folder,first=True,measured=measured)
            self.assertEqual([(ids[-1],[.2]*3,.045)],measured)

    def test_resume_one_large_country_after_budget_and_directory_changes(self):
        from test_run import run
        from contextlib import contextmanager
        from unittest.mock import MagicMock
        cancel=MagicMock()
        cancel.is_set.return_value=False
        cancel.wait.return_value=False
        visited=[]
        @contextmanager
        def control():
            yield lambda cmd:visited.append(cmd.split("$")[1])
        ids=[f"{i:040X}" for i in range(1,102)]
        more=[]
        with tempfile.TemporaryDirectory() as tmp,patch.object(run,"tor_trace",return_value=("NL",25)):
            folder=Path(tmp)
            run.country_sweep({"NL":ids},None,control,cancel,folder,budget=1e-10,pending=more.append)
            self.assertEqual(visited,ids[:1])
            updated=ids[:2]+ids[3:]+[ids[-1],"A"*40]
            run.country_sweep({"NL":updated},None,control,cancel,folder,pending=more.append)
            self.assertEqual(more,[True,False])
            self.assertEqual(visited,sorted(set(updated)))
            report=json.loads((folder/"tor-pass.json").read_text())
            self.assertEqual(report["total"],report["checked"])
            self.assertEqual(report["done"],{})

    def test_outage_omission_and_confirmed_failure(self):
        from test_run import run
        from contextlib import nullcontext
        from unittest.mock import MagicMock
        cancel=MagicMock()
        cancel.is_set.return_value=cancel.wait.return_value=False
        a,b="A"*40,"B"*40
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            def sweep(ids,results):
                with patch.object(run,"tor_trace",side_effect=results):
                    run.country_sweep({"DE":ids},None,lambda:nullcontext(lambda cmd:None),cancel,folder)
                return json.loads((folder/"tor-samples.json").read_text())
            ok=("DE",10)
            sweep([a,b],[ok,ok])
            self.assertIn(a,sweep([b],[ok]))
            self.assertIn(a,sweep([a,b],[None,None]))
            self.assertIn(a,sweep([a,b],[None,ok]))
            self.assertNotIn(a,sweep([a,b],[None,ok]))
            self.assertIn(a,sweep([a,b],[ok,ok]))

    @unittest.skipUnless(__import__("os").name=="posix","systemd only")
    def test_system_profile_directory_has_one_writer(self):
        from test_run import run
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            with run.profile_owner(directory,False) as active:
                self.assertTrue(active)
                with run.profile_owner(directory,True) as preview:
                    self.assertFalse(preview)
            with run.profile_owner(directory,True) as preview:
                self.assertTrue(preview)

    def test_ignore_malformed_country_cache(self):
        rows=dict(settings_ui.countries({"DE":{"tor":None,"vless":-1},"NL":[],"FR":{"hysteria2":65}},"mixed"))
        self.assertEqual(set(rows),{"","fr"})
        self.assertIn("HYSTERIA2 65",rows["fr"])

    def test_filter_country_in_terminal(self):
        from unittest.mock import MagicMock
        screen=MagicMock()
        screen.getmaxyx.return_value=(14,60)
        rows=settings_ui.countries({},"tor")
        for word in ("AU","австрал"):
            screen.get_wch.side_effect=[*word,"\n"]
            index=settings_ui.choose(screen,"Страна",[text for code,text in rows],search=True)
            self.assertEqual(rows[index][0],"au")

    def test_country_menu_refresh_keeps_selected_index(self):
        import curses
        from unittest.mock import MagicMock
        screen=MagicMock()
        screen.getmaxyx.return_value=(12,80)
        screen.getch.side_effect=[curses.KEY_DOWN,-1,10]
        refresh=MagicMock(return_value=("Страна",["Авто","DE 40 мс"]))
        self.assertEqual(1,settings_ui.choose(screen,"Страна",["Авто","DE"],refresh))
        refresh.assert_called_once()
        self.assertTrue(any("DE 40" in call.args[2] for call in screen.addnstr.call_args_list))

    def test_visible_commands_on_small_terminals(self):
        for width in range(39,125):
            for active in (False,True):
                text=settings_ui.network_keys(active,width)
                self.assertLessEqual(len(text),width)
                for key in ("Enter","C","P","?"):
                    self.assertIn(key,text)
                self.assertIn("Отключить" if active else "Подключить",text)
        self.assertEqual({r.name for r in resources.RESOURCES},
                         {name for _,name in settings_ui.RESOURCE_FILES})

    def test_menu_retains_current_option(self):
        from unittest.mock import MagicMock
        screen=MagicMock()
        screen.getmaxyx.return_value=(12,50)
        screen.getch.return_value=10
        self.assertEqual(2,settings_ui.choose(screen,"Выбор",["A","B","C"],initial=2))
        self.assertEqual(0,settings_ui.choose(screen,"Выбор",["A"],initial=2))

    def test_report_skips_invalid_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            good=dict(ID="1",Country="NL",IP="192.0.2.1",MS=15,Protocol="tor")
            (folder/"routes.json").write_text(json.dumps({"Servers":[{},good,None],"Sources":[]}))
            self.assertEqual({"Servers":[good],"Sources":{}},settings_ui.read_report(folder))

    def test_new_pin_survives_legacy_profile_migration(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t)/"sources.json"
            for mode in ("shadowsocks","mixed","vmess"):
                with self.subTest(mode=mode):
                    path.write_text(json.dumps(dict(profile_mode=mode, proxy_links=["ss://old","hy2://pw@host:443"],
                        route_rules=["pin:aaaaaaaaaaaaaaaa","favorite:bbbbbbbbbbbbbbbb"])))
                    old = settings_ui.read_values(path)["route_rules"]
                    new = [*old, "pin:cccccccccccccccc"]
                    settings_ui.write_value(path, "route_rules", old, new)
                    self.assertEqual(settings_ui.read_values(path)["route_rules"],new)
                    self.assertEqual(json.loads(path.read_text()),dict(profile_mode="auto",
                        proxy_links=["hy2://pw@host:443"],route_rules=new))

    def test_unsupported_new_link_cannot_be_silently_saved(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t)/"sources.json"
            links = ["ss://old"]
            with self.assertRaisesRegex(ValueError, "VLESS"):
                settings_ui.write_value(path,"proxy_links",[],links)
            self.assertFalse(path.exists())
            self.assertEqual(links,["ss://old"])

    def test_settings_saved_together_or_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"sources.json"
            path.write_text("{}")
            original=resources.settings(path)
            with self.assertRaises(ValueError):
                settings_ui.write_values(path,original,{"exit_country":"de","profile_mode":"unknown"})
            self.assertEqual("{}",path.read_text())
            with patch.object(resources,"save",wraps=resources.save) as save:
                settings_ui.write_values(path,original,{"exit_country":"de","profile_mode":"vless"})
                save.assert_called_once()
            with self.assertRaises(ValueError):
                settings_ui.write_values(path,original,{"exit_country":"nl","strategy":"latency"})
            self.assertEqual({"exit_country":"de","profile_mode":"vless"},json.loads(path.read_text()))

    def test_strict_network_commands_cannot_expose_cached_ranking(self):
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t)
            config=folder/"sources.json"
            config.write_text('{"strict_privacy":true,"profile_mode":"mixed"}')
            ui=settings_ui.Profiles(folder/"unused",folder)
            ui.system=False
            ui.path=config
            ui.policy=resources.settings(config)
            with patch.object(settings_ui,"read_report",side_effect=AssertionError("read private history")):
                for key in "psve":
                    self.assertIn("только Tor",ui.handle(None,ord(key)))
            self.assertNotIn("напрямую",settings_ui.route_summary(ui.policy))
            self.assertEqual("auto",resources.settings(config)["profile_mode"])

    def test_vpn_type_retains_pinned_protocol(self):
        for protocol in ("vless", "hysteria2"):
            with self.subTest(protocol=protocol), tempfile.TemporaryDirectory() as t:
                folder = Path(t)
                ui = settings_ui.Profiles(None, folder)
                ui.path = folder/"sources.json"
                ui.path.write_text(json.dumps({"profile_mode":protocol}))
                with patch.object(settings_ui, "choose", return_value=2) as choose:
                    ui.handle(None,ord("p"))
                    self.assertEqual(choose.call_args.kwargs["initial"],2)
                self.assertEqual(resources.settings(ui.path)["profile_mode"],protocol)

    def test_reset_rules_requires_explicit_confirmation(self):
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            ui = settings_ui.Profiles(None, folder)
            ui.path = folder/"sources.json"
            original = '{"route_rules":["favorite:0123456789abcdef"]}'
            ui.path.write_text(original)
            for answer in (None,0):
                with patch.object(settings_ui,"choose",side_effect=[0,answer]):
                    ui.handle(None,ord("s"))
                self.assertEqual(ui.path.read_text(),original)
            with patch.object(settings_ui,"choose",side_effect=[0,1]):
                ui.handle(None,ord("s"))
            self.assertEqual(resources.settings(ui.path)["route_rules"],[])

    def test_unchanged_zip_does_not_rewrite_settings(self):
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t)
            config=folder/"sources.json"
            link="hy2://pw@host:443"
            config.write_text(json.dumps({"imported_links":[link]}))
            archive=folder/"links.zip"
            with zipfile.ZipFile(archive,"w") as z:z.writestr("all.txt",link)
            ui=settings_ui.Profiles(folder/"unused",folder)
            ui.path=config
            ui.system=False
            with patch.object(settings_ui,"input_line",return_value=str(archive)),patch.object(settings_ui,"write_value") as save:
                from unittest.mock import MagicMock
                self.assertIn("уже",ui.handle(MagicMock(),ord("i")))
                save.assert_not_called()

    def test_trace_backup_preserves_socks_identity(self):
        from test_run import run
        from threading import Event
        with patch.object(run,"trace_request",side_effect=[ValueError(),("NL",22)]) as trace:
            self.assertEqual(run.tor_trace("isolated",Event(),"id"),("NL",22))
            self.assertEqual([x.args[3] for x in trace.call_args_list],list(run.TRACE_URLS))
            self.assertTrue(all(x.args[0]=="isolated" and x.args[2]=="id" for x in trace.call_args_list))
        with patch.object(run,"trace_request",return_value=("FR",5)) as trace:
            run.tor_trace("isolated",Event())
            trace.assert_called_once()

    def test_speed_backup_keeps_three_samples_from_same_host(self):
        from test_run import run
        from threading import Event
        with patch("bridge_health.measure",side_effect=[None,.4,.2,.3]) as measure:
            self.assertEqual(run.download_times("proxy",Event(),"same"),[.2,.3,.4])
            urls=[call.args[1] for call in measure.call_args_list]
            self.assertNotEqual(urls[0],urls[1])
            self.assertEqual(len(set(urls[1:])),1)
            self.assertTrue(all(call.kwargs["identity"]=="same" for call in measure.call_args_list))
