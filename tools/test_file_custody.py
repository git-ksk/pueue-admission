"""Real disposable owner-only files, no production state or credential access."""
from pathlib import Path
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from resource_file_custody import FileCustody, KEY_FILE, _acl_api, _no_acl, initialize
from resource_payload import CustodyScope, KeyRef, PayloadUnavailable


@unittest.skipUnless(sys.platform=="darwin" and os.geteuid()!=0,"macOS unprivileged custody")
class FileCustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()/"custody";self.root.mkdir(mode=0o700)
        self.scope=CustodyScope(os.geteuid(),"pueue-admission","a"*32)
        self.key=self.root/KEY_FILE
    def init(self):
        self.pin=initialize(self.root,self.scope)
        return FileCustody(self.scope,self.root,self.pin)
    def test_explicit_init_read_only_and_distinct_keys(self):
        self.assertFalse(self.key.exists())
        with self.assertRaises(PayloadUnavailable):FileCustody(self.scope,self.root,"a"*64).identity(self.scope)
        self.assertFalse(self.key.exists())
        p=self.init();before=self.key.read_bytes();i=p.identity(self.scope);k=p.current_encrypt_key(self.scope)
        self.assertEqual(len(i.key),32);self.assertEqual(len(k.key),32);self.assertNotEqual(i.key,k.key)
        self.assertNotEqual(i.key_id,k.key_id);self.assertEqual((i.version,k.version),(1,1))
        self.assertEqual(p.decrypt_key(self.scope,KeyRef(k.key_id,1)),k.key)
        for verb in (lambda:initialize(self.root,self.scope),lambda:p.create(self.scope),lambda:p.rotate(self.scope),
                     lambda:p.retire(self.scope,KeyRef(k.key_id,1)),lambda:p.decrypt_key(self.scope,KeyRef(i.key_id,1))):
            with self.assertRaises(PayloadUnavailable):verb()
        self.assertEqual(self.key.read_bytes(),before)
        self.assertEqual(self.key.stat().st_mode&0o777,0o600)
    def test_guarded_paths_scope_and_content(self):
        p=self.init();raw=self.key.read_bytes();other=self.root.parent/"hold"
        wrong=CustodyScope(os.geteuid(),"pueue-admission","b"*32)
        with self.assertRaises(PayloadUnavailable):p.identity(wrong)
        with self.assertRaises(PayloadUnavailable):FileCustody(wrong,self.root,self.pin).identity(wrong)
        self.key.chmod(0o640)
        try:
            with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
        finally:self.key.chmod(0o600)
        self.key.rename(other)
        try:
            with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
            self.key.symlink_to(other)
            try:
                with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
            finally:self.key.unlink()
            os.link(other,self.key)
            try:
                with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
            finally:self.key.unlink()
        finally:other.rename(self.key)
        self.key.write_bytes(raw+b" ")
        with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
        with self.assertRaises(PayloadUnavailable):FileCustody(self.scope,self.root,hashlib.sha256(raw+b" ").hexdigest()).identity(self.scope)
        self.key.write_bytes(raw)
        self.root.chmod(0o750)
        try:
            with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
        finally:self.root.chmod(0o700)
        self.assertEqual(self.key.read_bytes(),raw)
    def test_cached_acl_signatures_never_cache_results_or_errno(self):
        _acl_api.cache_clear()
        self.addCleanup(_acl_api.cache_clear)
        # Use synthetic empty data. Change the ACL without touching the
        # mode, path or opened descriptor; the next call must still deny.
        first=self.root/"first"
        second=self.root/"second"
        for path in (first,second):path.touch(mode=0o600)
        with patch.object(ctypes,"CDLL",wraps=ctypes.CDLL) as load:
            with first.open("rb") as checked,second.open("rb") as clean:
                fd=checked.fileno()
                _no_acl(fd)
                subprocess.run(["/bin/chmod","+a","everyone deny execute",str(first)],check=True,capture_output=True)
                try:
                    self.assertEqual(first.stat().st_mode&0o777,0o600)
                    with self.assertRaises(PayloadUnavailable):_no_acl(fd)
                    _no_acl(clean.fileno())
                    with self.assertRaises(PayloadUnavailable):_no_acl(-1)
                    _no_acl(clean.fileno())  # do not carry EBADF elsewhere
                finally:
                    subprocess.run(["/bin/chmod","-N",str(first)],check=True,capture_output=True)
                _no_acl(fd)  # after removing the synthetic ACL only
            with self.assertRaises(PayloadUnavailable):_no_acl(fd)
        load.assert_called_once_with(None,use_errno=True)

    def test_acl_and_partial_initialization_hold(self):
        p=self.init();before=self.key.read_bytes()
        # An ACL entry is denied even when mode 0600 remains unchanged.
        try:
            subprocess.run(["/bin/chmod","+a","everyone deny execute",str(self.key)],check=True,capture_output=True)
            with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
        finally:subprocess.run(["/bin/chmod","-N",str(self.key)],check=True,capture_output=True)
        self.assertEqual(self.key.read_bytes(),before)
        self.key.unlink();(self.root/".pending-test").touch(mode=0o600)
        with self.assertRaises(PayloadUnavailable):initialize(self.root,self.scope)
        self.assertFalse(self.key.exists())
