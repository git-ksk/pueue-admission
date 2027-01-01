"""Disposable storage primitive comparison. No operational data or daemon."""
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, data):
    tmp = path.with_suffix(".next")
    with tmp.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    sync(path.parent)


def database(path):
    db = sqlite3.connect(path, timeout=0)
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA temp_store=MEMORY")
    return db


def require(condition):
    if not condition:
        raise RuntimeError("storage check failed")


def measure(root, size):
    blob = os.urandom(size)
    path = root / "claims.bin"
    dbpath = root / "claims.db"
    publish(path, blob)
    db = database(dbpath)
    db.execute("CREATE TABLE claims (id INTEGER PRIMARY KEY, data BLOB NOT NULL)")
    with db:
        db.execute("INSERT INTO claims VALUES(1,?)", (blob,))
    peer = database(dbpath)
    db.execute("BEGIN IMMEDIATE")
    try:
        peer.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as exc:
        require(exc.sqlite_errorcode == sqlite3.SQLITE_BUSY)
    else:
        raise RuntimeError("unexpected concurrent writer")
    db.rollback()
    peer.close()
    with (root/"lock").open("xb") as owner, (root/"lock").open("rb") as other:
        fcntl.flock(owner, fcntl.LOCK_EX)
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise RuntimeError("unexpected second owner")
    samples = {"replace": [], "sqlite": []}
    for _ in range(25):
        blob = os.urandom(size)
        start = time.monotonic_ns()
        publish(path, blob)
        samples["replace"].append(time.monotonic_ns()-start)
        start = time.monotonic_ns()
        with db:
            db.execute("UPDATE claims SET data=? WHERE id=1", (blob,))
        samples["sqlite"].append(time.monotonic_ns()-start)
    db.close()
    for kind in samples:
        code = """import os,sqlite3
db=sqlite3.connect("claims.db")
db.execute("UPDATE claims SET data=? WHERE id=1",(b"incomplete",))
os._exit(42)"""
        if kind == "replace":
            code = """import os
with open("claims.next","xb") as f:
    f.write(b"incomplete")
    f.flush()
    os.fsync(f.fileno())
os._exit(42)"""
        require(subprocess.run([sys.executable,"-I","-B","-c",code],cwd=root,timeout=10).returncode==42)
    db = database(dbpath)
    require(db.execute("SELECT data FROM claims").fetchall() == [(blob,)] and path.read_bytes() == blob)
    db.close()
    return {kind:round(statistics.median(values)/1e6,3) for kind,values in samples.items()}


if __name__ == "__main__":
    os.umask(0o077)
    for n in (4096, 262144, 1048576):
        with tempfile.TemporaryDirectory() as d:
            print(json.dumps({"bytes":n,"samples":25,"median_commit_ms":measure(Path(d),n)}))
