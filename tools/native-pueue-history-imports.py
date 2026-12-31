#!/usr/bin/env python3
"""Installed first-import proof for the candidate's exact offline package.

Each isolated Python process starts with no imported payload/custody
dependencies. No daemon, real HOME or system package installation.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

REPO=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO))
import resource_package as pkg
import resource_migration_route as route

MODULES=("resource_history_runtime","resource_output","resource_diagnostics")
CHILD=r"""
import importlib,importlib.metadata,json,sys,types
from pathlib import Path
generation,first,mode=Path(sys.argv[1]),sys.argv[2],sys.argv[3]
names=("cryptography","cffi","_cffi_backend","pycparser")
assert sys.flags.isolated and sys.dont_write_bytecode
assert not any(n.split(".")[0] in names or n=="resource_payload" for n in sys.modules)
assert generation.parent.name=="admission-versions" and generation.resolve(strict=True)==generation
sys.path.insert(0,str(generation))
if mode=="foreign":
    # Foreign preloaded dependency is not a trusted fallback even if it
    # claims the expected name. No real outside package is read.
    foreign=types.ModuleType("cryptography");foreign.__file__="/untrusted/cryptography.py"
    sys.modules["cryptography"]=foreign
    try:importlib.import_module(first)
    except ValueError:
        assert sys.modules.get("cryptography") is foreign and "resource_payload" not in sys.modules
        print("FOREIGN_DEPENDENCY_DENIED");raise SystemExit(0)
    raise AssertionError("foreign dependency accepted")
assert mode=="first"
module=importlib.import_module(first)
import resource_payload,resource_package
assert Path(module.__file__).resolve()==generation/(first+".py")
assert Path(resource_payload.__file__).resolve()==generation/"resource_payload.py"
deps=generation/"deps";resource_package.dependency_origins(deps)
for name in names:
    assert name in sys.modules and Path(sys.modules[name].__file__).resolve().is_relative_to(deps)
for meta in resource_package.WHEELS.values():
    assert importlib.metadata.version(meta["name"])==meta["version"]
manifest=resource_package.verify_generation(generation)
assert manifest["artifact_sha256"]==sys.argv[4] and manifest["revision"]==sys.argv[5]
print("INSTALLED_FIRST_IMPORT_PINNED")
"""

def main():
    p=argparse.ArgumentParser();p.add_argument("--artifact",required=True,type=Path)
    p.add_argument("--sha256",required=True);p.add_argument("--revision",required=True);a=p.parse_args()
    os.umask(0o077);pkg.target_ok();py=route.fixed_python()
    raw=pkg.private_file(a.artifact,pkg.MAX_ARCHIVE,0o400)
    with tempfile.TemporaryDirectory(prefix="pa-import-proof-",dir="/tmp") as name:
        root=Path(name).resolve()
        parent=root/"admission-versions";parent.mkdir(mode=0o700)
        generation=parent/("a"*32);generation.mkdir(mode=0o700)
        manifest=pkg.populate(generation,raw,a.sha256,a.revision)
        assert manifest["version"]==pkg.VERSION and pkg.verify_generation(generation)==manifest
        env={"HOME":str(root),"PATH":"/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"}
        for module in MODULES:
            for mode,expected in (("first",b"INSTALLED_FIRST_IMPORT_PINNED\n"),("foreign",b"FOREIGN_DEPENDENCY_DENIED\n")):
                r=subprocess.run([str(py),"-I","-B","-c",CHILD,str(generation),module,mode,a.sha256,a.revision],
                                 env=env,cwd=generation,stdin=subprocess.DEVNULL,capture_output=True,timeout=25)
                if r.returncode!=0 or r.stdout!=expected or r.stderr:
                    print(json.dumps({"module":module,"mode":mode,"passed":False}));raise SystemExit(1)
                print(json.dumps({"module":module,"mode":mode,"passed":True}))
        assert pkg.verify_generation(generation)==manifest
    print("INSTALLED_CRYPTO_FIRST_IMPORT_6_PASS")

if __name__=="__main__":main()
