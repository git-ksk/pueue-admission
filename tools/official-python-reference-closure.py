"""Read-only reference comparison, run by the OS audit Python, not candidate."""
import hashlib
import os
from pathlib import Path
import stat
import sys

class Hold(Exception):
    pass

def require(ok, category):
    if not ok:
        raise Hold(category)

def root_integrity(p):
    for x in (p,*p.parents):
        s=x.lstat()
        require(stat.S_ISDIR(s.st_mode) and not x.is_symlink(),"path")
        require(s.st_uid==0 and not s.st_mode&0o022 and not os.access(x,os.W_OK),"mode")

def digest(p):
    with p.open("rb") as f:
        before=os.fstat(f.fileno())
        d=hashlib.sha256()
        while True:
            chunk=f.read(1024*1024)
            if not chunk:break
            d.update(chunk)
        after=os.fstat(f.fileno())
        require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"digest")
        return d.hexdigest()

def inventory(root, existing):
    base=root/"lib/python3.14"
    require(base.is_dir() and not base.is_symlink(),"path")
    result={};count=total=0
    def walk_error(_error):
        # Incomplete traversal must never resemble a matching inventory.
        raise Hold("inventory")
    for current,dirs,files in os.walk(base,followlinks=False,onerror=walk_error):
        cur=Path(current)
        # These paths cannot participate in isolated -S/-X/-B imports.
        dirs[:]=sorted(d for d in dirs if d!="__pycache__" and not (cur==base and d=="site-packages"))
        for name in [*dirs,*files]:
            p=cur/name;rel=p.relative_to(root).as_posix();st=p.lstat()
            count+=1;total+=max(st.st_size,0)
            require(count<=50000 and total<=512*1024*1024,"bounds")
            if existing:
                require(st.st_uid==0 and (stat.S_ISLNK(st.st_mode) or not st.st_mode&0o022)
                        and not os.access(p,os.W_OK),"mode")
            if stat.S_ISLNK(st.st_mode):
                # Link target must be well-defined, inside the verified
                # distribution tree. Directory or escaping links HOLD.
                target=p.resolve(strict=True)
                require(target.is_file() and target.is_relative_to(root),"link")
                if existing:root_integrity(target.parent)
                t=target.lstat()
                require(stat.S_ISREG(t.st_mode) and (not existing or (t.st_uid==0 and not t.st_mode&0o022 and not os.access(target,os.W_OK))),"link")
                result[rel]=("link",os.readlink(p),target.relative_to(root).as_posix(),digest(target))
            elif stat.S_ISDIR(st.st_mode):
                result[rel]=("dir",)
            elif stat.S_ISREG(st.st_mode):
                result[rel]=("file",digest(p))
            else:raise Hold("inventory")
    zipfile=root/"lib/python314.zip"
    if os.path.lexists(zipfile):
        z=zipfile.lstat()
        require(stat.S_ISREG(z.st_mode) and z.st_size<=64*1024*1024 and (not existing or (z.st_uid==0 and not z.st_mode&0o022 and not os.access(zipfile,os.W_OK))),"mode")
        result["lib/python314.zip"]=("file",digest(zipfile))
    return result

try:
    actual=Path(sys.argv[1]);ref=Path(sys.argv[2])
    # Real and effective IDs must agree for the access() check. It catches
    # an ACL granting the actual nonroot process write access despite mode.
    require(os.getuid()==os.geteuid() and os.geteuid()!=0,"mode")
    require(actual==Path("/Library/Frameworks/Python.framework/Versions/3.14") and actual.resolve(strict=True)==actual,"path")
    require(ref.resolve(strict=True)==ref,"path")
    root_integrity(actual);root_integrity(actual/"lib/python3.14")
    for x in ("bin/python3.14","Python","Resources/Python.app/Contents/MacOS/Python",
              "Resources/Python.app/Contents/Info.plist","Resources/Python.app/Contents/_CodeSignature/CodeResources"):
        p=actual/x
        require(p.resolve(strict=True)==p,"path")
        root_integrity(p.parent)
        st=p.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and not os.access(p,os.W_OK),"mode")
    a=inventory(actual,True);b=inventory(ref,False)
    require(a.keys()==b.keys(),"inventory")
    require(a==b,"digest")
    print("OFFICIAL_PYTHON_CLOSURE_PASS")
except Hold as e:
    print("OFFICIAL_PYTHON_CLOSURE_HOLD "+str(e));sys.exit(75)
except (OSError,ValueError,TypeError,IndexError):
    print("OFFICIAL_PYTHON_CLOSURE_HOLD path");sys.exit(75)
