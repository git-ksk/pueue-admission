"""Fixed synthetic native-launcher child. No caller-selected code or key."""
import os
import socket
import sys


def verify_loaded_images(reference):
    import ctypes
    import hashlib
    from pathlib import Path
    import stat
    import subprocess
    import time
    deadline=time.monotonic()+25
    canonical=Path("/Library/Frameworks/Python.framework/Versions/3.14")
    if os.getuid()!=os.geteuid() or os.geteuid()==0:
        raise RuntimeError("image-owner")
    if reference.resolve(strict=True)!=reference or not reference.is_dir():
        raise RuntimeError("reference")
    expected_paths={str(canonical/p) for p in ("lib/python314.zip","lib/python3.14","lib/python3.14/lib-dynload")}
    if set(sys.path)!=expected_paths or len(sys.path)!=len(expected_paths):
        raise RuntimeError("import-path")
    # Require the actual kernel process image and exact framework library
    # among the authenticated non-system images; a nonempty unrelated
    # subset would not establish the interpreter's loader closure.
    image=ctypes.create_string_buffer(4096)
    process_path=ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
    process_path.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32]
    process_path.restype=ctypes.c_int
    if process_path(os.getpid(),image,len(image))<=0:
        raise RuntimeError("kernel-image")
    actual=Path(os.fsdecode(image.value)).resolve(strict=True)
    allowed={canonical/"bin/python3.14",canonical/"Resources/Python.app/Contents/MacOS/Python"}
    if actual not in allowed:
        raise RuntimeError("kernel-image")
    required={actual.relative_to(canonical),Path("Python")}
    loaded=ctypes.CDLL(None)
    count=loaded._dyld_image_count
    count.restype=ctypes.c_uint32
    name=loaded._dyld_get_image_name
    name.argtypes=[ctypes.c_uint32]
    name.restype=ctypes.c_char_p
    req='anchor apple generic and certificate leaf[subject.OU] = BMM5U3QVKW'
    def digest(p):
        return hashlib.sha256(p.read_bytes()).digest()
    before=count()
    if not 1<=before<=1024:raise RuntimeError("image-count")
    paths=[]
    for i in range(before):
        raw=name(i)
        if not raw:raise RuntimeError("image-name")
        path=Path(os.fsdecode(raw))
        if not path.is_absolute() or ".." in path.parts:
            raise RuntimeError("image-path")
        # Platform trust for OS-provided shared-cache images; do not permit
        # /Library, toolcache, Homebrew, @rpath or other non-system image.
        if str(path).startswith(("/System/Library/","/usr/lib/")):
            continue
        p=path.resolve(strict=True)
        if not p.is_relative_to(canonical):
            raise RuntimeError("image-scope")
        rel=p.relative_to(canonical)
        expected=reference/rel
        for x in (p,*p.parents):
            st=x.lstat()
            if x.is_symlink() or st.st_uid!=0 or st.st_mode&0o022 or os.access(x,os.W_OK):
                raise RuntimeError("image-mode")
        s=p.lstat()
        if (not stat.S_ISREG(s.st_mode) or not expected.is_file() or expected.resolve(strict=True)!=expected
                or not 0<s.st_size<=128*1024*1024):
            raise RuntimeError("image-file")
        if digest(p)!=digest(expected):
            raise RuntimeError("image-digest")
        remaining=deadline-time.monotonic()
        if len(paths)>=32 or remaining<=0:
            raise RuntimeError("image-bound")
        if subprocess.run(["/usr/bin/codesign","--verify","--strict","--all-architectures","-R="+req,str(p)],
                          stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                          env={"PATH":"/usr/bin:/bin"},timeout=min(remaining,5)).returncode:
            raise RuntimeError("image-signature")
        paths.append(rel)
    if count()!=before or not required.issubset(paths) or time.monotonic()>deadline:
        raise RuntimeError("image-changed")


def main():
    if len(sys.argv) not in (2,3) or os.getuid()!=os.geteuid() or not os.geteuid():
        sys.exit(61)
    # Darwin/CPython can populate these under an empty spawn environment.
    if set(os.environ)-{"LC_CTYPE","__CF_USER_TEXT_ENCODING"}:
        sys.exit(62)
    if len(sys.argv)==3:
        from pathlib import Path
        try:
            # The dedicated launcher passes its build-pinned package
            # reference and empty bytecode cache, not user-selected code.
            if not sys.pycache_prefix or list(Path(sys.pycache_prefix).iterdir()):
                raise RuntimeError("cache")
            for name in os.listdir("/dev/fd"):
                if name.isdecimal() and int(name)>2:
                    try:os.fstat(int(name))
                    except OSError:continue
                    raise RuntimeError("descriptor")
            verify_loaded_images(Path(sys.argv[2]))
        except Exception:
            sys.exit(65)
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as channel:
            channel.settimeout(2)
            channel.connect(sys.argv[1])
            channel.sendall(b"Q")
            if channel.recv(1)!=b"R":
                sys.exit(64)
    except OSError:
        sys.exit(63)


if __name__=="__main__":
    main()
