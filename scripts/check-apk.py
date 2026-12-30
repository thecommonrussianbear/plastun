"""Validate APK contents and actual native ELF machines for the selected variant."""
import sys
from pathlib import Path
from zipfile import ZipFile

MACHINES = {"arm64-v8a":(2,183), "armeabi-v7a":(1,40), "x86_64":(2,62)}


def check(path,abis):
    with ZipFile(path) as apk:
        assert apk.testzip() is None, path
        names=apk.namelist()
        assert len(names)==len(set(names)), "duplicate files"
        for file in ("classes.dex","AndroidManifest.xml","assets/bundled/bridges.txt"):
            assert apk.getinfo(file).file_size>0, file
        for file in ("tor-geoip","tor-geoip6"):
            assert apk.getinfo("assets/bundled/"+file).file_size>=1000000,file
        for abi in abis:
            prefix="lib/"+abi+"/"
            libs=[f for f in names if f.startswith(prefix) and f.endswith(".so")]
            assert prefix+"liblyrebird.so" in libs,abi
            assert any(f.endswith(("/libgojni.so","/libbox.so")) for f in libs),libs
            for file in libs:
                with apk.open(file) as stream:
                    header=stream.read(20)
                assert header[:4]==b"\x7fELF" and header[5]==1,file
                assert (header[4],int.from_bytes(header[18:20],"little"))==MACHINES[abi],file
            print(Path(path).name,abi,len(libs),"ELF libraries verified")


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2:])
