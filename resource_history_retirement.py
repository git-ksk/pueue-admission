"""Private C3 retirement file primitives.

These functions do not establish native/worker/START authority. The narrow
retirement orchestrator must hold those existing fences, prove eligibility,
and authenticate the exact index plan before invoking the write operations.
Never call from normal submission or dispatcher paths.
"""
from dataclasses import dataclass, field
import base64
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat

# Authenticate package dependencies before directly importing cryptography.
from resource_payload import PrivateRecords
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import resource_history_index as hi

ARCHIVE_LIMIT=32*1024*1024
_MAX_DIRECTORY_ENTRIES=8192
_COMPONENT=re.compile(r"[A-Za-z0-9_.-]{1,255}",re.ASCII)

def _name(value):
    hi._need(type(value) is str and value not in (".","..") and _COMPONENT.fullmatch(value) is not None)
    return value

def _manifest(items,key):
    return [[name,len(value),hmac.new(key,b"history-archive-file-v1\0"+name.encode()+b"\0"+value,
                 hashlib.sha256).hexdigest()] for name,value in sorted(items.items())]

@dataclass(frozen=True)
class _PreparedArchive:
    # Sensitive bytes never appear in repr/logs or the index plan.
    token: str
    raw: bytes=field(repr=False)
    descriptor: dict
    aad: bytes=field(repr=False)

def _prepare_archive(token,items,key,context):
    """Prepare exact ciphertext and commitment BEFORE the durable plan."""
    hi._need(hi._hex(token,hi._HEX32) and type(key) is bytes and len(key)==32
             and type(items) is dict and items
             and all(type(k) is str and len(k.split("/"))==2 and all(_name(n) for n in k.split("/"))
                     and type(v) is bytes for k,v in items.items())
             and sum(len(v) for v in items.values())<=ARCHIVE_LIMIT)
    aad=hi._canonical(["history-archive-v1",context,token])
    manifest=_manifest(items,key)
    plain=hi._canonical({"manifest":manifest,"items":{k:base64.b64encode(v).decode("ascii") for k,v in items.items()}})
    hi._need(len(plain)<=ARCHIVE_LIMIT*2)
    nonce=secrets.token_bytes(12);raw=nonce+AESGCM(key).encrypt(nonce,plain,aad)
    descriptor={"kind":"terminal","ref":token,"manifest_sha256":hi._sha(hi._canonical(manifest)),
                "bytes":len(raw),"proof_sha256":hi._sha(raw)}
    hi._archive(descriptor,token,"ARCHIVED")
    return _PreparedArchive(token,raw,descriptor,aad)

def _read_archive(root,prepared,items,key):
    """Authenticate exact still-present archive bytes/manifest, no plaintext output."""
    hi._need(type(prepared) is _PreparedArchive and type(key) is bytes and len(key)==32)
    manifest=_manifest(items,key)
    expected=hi._canonical({"manifest":manifest,"items":{k:base64.b64encode(v).decode("ascii") for k,v in items.items()}})
    with PrivateRecords(root)._directory() as fd:
        raw,pin=hi._read(fd,prepared.token+".archive",ARCHIVE_LIMIT*2+64)
        hi._need(raw==prepared.raw and len(raw)==prepared.descriptor["bytes"]
                 and hi._sha(raw)==prepared.descriptor["proof_sha256"]
                 and hi._sha(hi._canonical(manifest))==prepared.descriptor["manifest_sha256"]
                 and AESGCM(key).decrypt(raw[:12],raw[12:],prepared.aad)==expected)
        hi._same_file(fd,prepared.token+".archive",pin)
    return prepared.descriptor.copy()

def _publish_archive(root,prepared,items,key,check_plan):
    """Exactly one O_EXCL archive write; caller verifies the prepared fence."""
    hi._need(type(prepared) is _PreparedArchive and check_plan() is True)
    with PrivateRecords(root)._directory() as fd:
        hi._publish_new(fd,prepared.token+".archive",prepared.raw)
    hi._need(check_plan() is True)
    return _read_archive(root,prepared,items,key)

def _directory_inventory(fd):
    parent=hi._dir_pin(os.fstat(fd))
    names=sorted(os.listdir(fd));hi._need(len(names)<=_MAX_DIRECTORY_ENTRIES)
    entries={}
    for name in names:
        _name(name);st=os.stat(name,dir_fd=fd,follow_symlinks=False)
        hi._need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                 and st.st_nlink==1 and stat.S_IMODE(st.st_mode) in (0o400,0o600))
        entries[name]=hi._pin(st)
    hi._need(parent==hi._dir_pin(os.fstat(fd)))
    return parent,entries

def _read_source(fd,name,expected,limit):
    h=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    with os.fdopen(h,"rb") as f:
        hi._need(hi._pin(os.fstat(f.fileno()))==expected and 0<=expected[5]<=limit)
        data=f.read(limit+1)
        hi._need(len(data)==expected[5] and hi._pin(os.fstat(f.fileno()))==expected
                 and hi._pin(os.stat(name,dir_fd=fd,follow_symlinks=False))==expected)
        return data

@dataclass(frozen=True)
class _SourceDirectory:
    category:str
    root:Path
    parent:tuple
    entries:dict=field(repr=False)
    selected:tuple

@dataclass(frozen=True)
class _SourceFiles:
    directories:tuple
    items:dict=field(repr=False)

def _capture_sources(specifications):
    """Capture only named target files, with exact peer metadata pins.

    Each specification is (category, owner-private root, predicate).
    Shared identity/generation files and peer records remain outside target.
    """
    directories=[];items={};total=0;parents=set();categories=set()
    for category,root,select in specifications:
        _name(category);hi._need(category not in categories)
        categories.add(category);root=Path(root)
        with PrivateRecords(root)._directory() as fd:
            parent,entries=_directory_inventory(fd)
            hi._need(parent not in parents and parent==hi._dir_pin(root.lstat()))
            parents.add(parent)
            selected=tuple(name for name in entries if select(name) is True)
            for name in selected:
                data=_read_source(fd,name,entries[name],ARCHIVE_LIMIT-total)
                items[category+"/"+name]=data;total+=len(data)
            hi._need(_directory_inventory(fd)==(parent,entries))
        directories.append(_SourceDirectory(category,root,parent,entries,selected))
    hi._need(total<=ARCHIVE_LIMIT and items)
    return _SourceFiles(tuple(directories),items)

def _check_sources(source,*,retired=False):
    """Compare exact known originals/peer entries; never infer from absence."""
    hi._need(type(source) is _SourceFiles and type(retired) is bool)
    for directory in source.directories:
        with PrivateRecords(directory.root)._directory() as fd:
            expected={n:p for n,p in directory.entries.items() if not retired or n not in directory.selected}
            hi._need(_directory_inventory(fd)==(directory.parent,expected)
                     and hi._dir_pin(directory.root.lstat())==directory.parent)
            if not retired:
                for name in directory.selected:
                    value=source.items[directory.category+"/"+name]
                    hi._need(_read_source(fd,name,expected[name],len(value))==value)
            hi._need(_directory_inventory(fd)==(directory.parent,expected))
    return True

def _retire_sources(source,check_committed,check_archive):
    """Retire exact captured originals only after durable tombstone+archive.

    No retry or compensation. If any unlink, fsync or peer check fails while
    the caller's journal is still active, the runtime must remain HOLD.
    """
    hi._need(check_committed() is True and check_archive() is True and _check_sources(source))
    for directory in source.directories:
        with PrivateRecords(directory.root)._directory() as fd:
            expected=dict(directory.entries)
            for name in directory.selected:
                hi._need(check_committed() is True and check_archive() is True
                         and hi._dir_pin(directory.root.lstat())==directory.parent
                         and _directory_inventory(fd)==(directory.parent,expected))
                raw=source.items[directory.category+"/"+name]
                hi._need(_read_source(fd,name,expected[name],len(raw))==raw)
                hi._same_file(fd,name,expected[name])
                os.unlink(name,dir_fd=fd);os.fsync(fd)
                del expected[name]
                hi._need(_directory_inventory(fd)==(directory.parent,expected))
    hi._need(_check_sources(source,retired=True) and check_committed() is True and check_archive() is True)
