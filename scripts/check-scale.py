"""Deterministic offline desktop stress and privacy check. No real accounts."""
from pathlib import Path
import json
import sys
import tempfile
import time
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"debian"))
import resources
import settings_ui


def main():
    started=time.monotonic()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        config=root/"sources.json"
        public=[f"trojan://fixture{i}@public.invalid:443" for i in range(10000)]
        private="trojan://personal@secret.invalid:443"
        settings_ui.write_value(config,"proxy_links",[],[private])
        for part in (public[:7000],public[4500:],public):
            with zipfile.ZipFile(root/"fixture.zip","w",zipfile.ZIP_DEFLATED) as z:
                z.writestr("all.txt","\n".join(part+part[:10])+"\n")
            old=resources.settings(config)["imported_links"]
            merged=resources.merge_import(old,root/"fixture.zip")
            settings_ui.write_value(config,"imported_links",old,merged)
        cfg=resources.settings(config)
        assert cfg["imported_links"]==public and cfg["proxy_links"]==[private]
        assert cfg["profile_mode"]=="mixed"
        settings_ui.notify_import(root,cfg)
        assert json.loads((root/"import-next.json").read_text())==public
        assert resources.public_archive(root,cfg)!=resources.public_archive(root,{})
        assert len(settings_ui.countries({"DE":{"tor":25,"vless":10}},"mixed"))>100
    print("10000 unique records, 3 imports, preserved private links, seconds",round(time.monotonic()-started,2))


if __name__=="__main__":
    main()
