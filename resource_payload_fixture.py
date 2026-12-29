"""Disposable source-only v3 compatibility adapter. Never packaged."""
from resource_payload import (Payload,PayloadUnavailable,PrivateRecords,Store as CoreStore,
    KeyMaterial,EnvelopeLane,attempt_record,_json,_strict_json,_encode_payload,
    derive_key,_HEX32,_HEX64,_ID,_TIMESTAMP,_SHA,_TOKEN)
import hashlib
import hmac
import json
import os
import shlex
import re
import secrets
import stat
from dataclasses import asdict,dataclass,replace
from datetime import datetime
from pathlib import Path

MAGIC=b"pueue-payload-poc-v2\0"

def _fail():
    return PayloadUnavailable("sealed payload unavailable; hold")

def reject():
    return PayloadUnavailable("isolated delivery held")

class Store(CoreStore):
    def __init__(self,root,key):
        super().__init__(root,key,magic=MAGIC)

@dataclass(frozen=True)
class Binding:
    queue: str
    token: str
    task_id: str
    created_at: str
    config_digest: str

    def aad(self):
        values = [
            (self.queue, _HEX32), (self.token, _HEX32), (self.task_id, _ID),
            (self.created_at, _TIMESTAMP), (self.config_digest, _HEX64),
        ]
        if not all(isinstance(v, str) and pattern.fullmatch(v) for v, pattern in values):
            raise _fail()
        try:
            stamp = datetime.fromisoformat(self.created_at)
            if stamp.utcoffset() is None:
                raise ValueError
        except ValueError:
            raise _fail() from None
        # Schema/route are deliberately distinct from any future production
        # wire format. Keep actual argv, env and cwd out of unencrypted AAD.
        return MAGIC + _json(["native-fixture", *(v for v, _ in values)])


APPROVAL = "isolated-synthetic-direct-v2"
PARK_APPROVAL = "isolated-synthetic-keyed-park-v2"
KIND = "build"
DISK = 512
FLOOR = 15
_SHA = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[0-9a-f]{32}")


def valid_key_reference(key_id,version):
    return type(key_id) is str and type(version) is int and (
        (key_id,version) in (("isolated-test-key",1),("isolated-rotated-key",2)))


@dataclass(frozen=True)
class Context:
    request_alias: str
    payload_proof: str
    manager_config: str
    policy: str
    kind: str = KIND
    disk_mib: int = DISK
    floor_gib: int = FLOOR
    approval: str = APPROVAL
    native_group: str = "heavy"
    key_id: str = "isolated-test-key"
    key_version: int = 1
    review_profile: str = ""
    cloud_ref_digest: str = ""

    def record(self):
        if (not all(type(x) is str and _SHA.fullmatch(x) for x in (
                self.request_alias, self.payload_proof, self.manager_config, self.policy))
                or self.kind not in ("build","heavy","unit","review","emulator","simulator","deploy")
                or type(self.disk_mib) is not int or not 0 < self.disk_mib <= 102400
                or type(self.floor_gib) not in (int,float) or not 10 <= self.floor_gib < 10000
                or self.approval not in (APPROVAL, PARK_APPROVAL)
                or type(self.review_profile) is not str or type(self.cloud_ref_digest) is not str
                or (self.review_profile and (self.kind!="review" or self.approval!=APPROVAL
                                             or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}",self.review_profile)))
                or (self.kind=="deploy" and (self.approval!=APPROVAL or not _SHA.fullmatch(self.cloud_ref_digest)))
                or (self.kind!="deploy" and self.cloud_ref_digest)
                or not valid_key_reference(self.key_id,self.key_version)
                or self.native_group not in ((("heavy","build") if self.approval==APPROVAL else ("heavy",))
                    if self.kind=="build" else ({"unit":"unit","review":"cloud-review"}.get(self.kind,"heavy"),))):
            raise reject()
        return asdict(self)


def decode_context(raw):
    if type(raw) is not dict:
        raise reject()
    try:
        ctx=Context(**raw)
        expected=ctx.record()
        if set(raw)!=set(expected) or any(type(raw[k]) is not type(v) or raw[k]!=v
                                          for k,v in expected.items()):
            raise reject()
        return ctx
    except (TypeError,ValueError,KeyError):
        raise reject() from None


@dataclass(frozen=True)
class BoundAttempt:
    native: Binding
    context: Context

    @property
    def token(self):
        return self.native.token

    def aad(self):
        return self.native.aad() + b"\0opaque-delivery-v3\0" + _json(self.context.record())


def _derive(master, name):
    return derive_key(master,name,domain=b"pueue-admission/isolated-direct-lane-v2/")


class FixtureLane(EnvelopeLane):
    """Exact historical v3 codec and key semantics for the source fixtures."""
    def __init__(self,path,fixture_key,provider=None):
        super().__init__(path,fixture_key,provider,derive=_derive,decode=decode_context,
                         bound_factory=BoundAttempt,schema=2)
        self._fixture_key=fixture_key

    def _payload_store(self,bound):
        ctx=bound.context
        ctx.record()
        if self.provider is None:
            if (ctx.key_id,ctx.key_version)!=("isolated-test-key",1):
                raise reject()
            key=self._fixture_key
        else:
            key=self.provider.get_decrypt_key(ctx.key_id,ctx.key_version)
        return Store(self.store.root,_derive(key,b"envelope"))

    def context(self, request_id, payload, config_digest, policy_digest, *, approval=APPROVAL,
                kind=KIND,disk=DISK,floor=FLOOR,group="heavy",key_id="isolated-test-key",key_version=1,review_profile="",cloud_ref_digest=""):
        if type(request_id) is not bytes or not request_id or len(request_id) > 256:
            raise reject()
        alias = hmac.new(self._alias_key, request_id, hashlib.sha256).hexdigest()
        ctx = Context(alias, self._proof(payload), config_digest, policy_digest, kind=kind,disk_mib=disk,
                      floor_gib=floor,approval=approval,native_group=group,key_id=key_id,key_version=key_version,
                      review_profile=review_profile,cloud_ref_digest=cloud_ref_digest)
        ctx.record()
        return ctx

# Source-only test provider. No package install dependency, no live key
# lookup, no generic arbitrary command interface. The public CLI's default
# route is unchanged. These constants identify the exact disposable fixture.
FIXTURE_LABEL = "SEALED_SYNTHETIC_LABEL_CANARY"
FIXTURE_REQUEST = b"isolated-source-build-fixture-v1"
FIXTURE_CWD = "SEALED_SYNTHETIC_CWD_CANARY"
FIXTURE_ARGS = (b"", b"SEALED_SYNTHETIC_ARG_CANARY", b"--token=synthetic\n \xff ' $PATH",
                "日本語".encode("utf-8"))
FIXTURE_ENV = {b"LC_ALL": b"C", b"PYTHONCOERCECLOCALE": b"0",
               b"ENVELOPE_TEST_VALUE": b"SEALED_SYNTHETIC_ENV_CANARY",
               b"ENVELOPE_TEST_EMPTY": b""}
NATIVE_LABEL = "opaque-source-build-fixture"
FIXTURE_REVIEW_PROMPT="SEALED_SYNTHETIC_ARG_CANARY-readonly-review"
FIXTURE_DEPLOY_SERVICE="fixture-opaque-service"
FIXTURE_DEPLOY_PROJECT="fixture-opaque-project"
FIXTURE_DEPLOY_REGION="us-central1"


class IsolatedKeyProvider:
    """Explicit two-generation mock; read-only worker, no host custody.

    Existing v1 remains the immutable compatibility identity anchor. The
    private owner-prepared mock rotation record is not an installation or
    Keychain interface. Missing/ambiguous/unavailable records hold.
    """
    key_id="isolated-test-key"
    version=1
    rotated_id="isolated-rotated-key"

    def __init__(self,reader,path,history=None):
        from pathlib import Path
        self.reader,self.path=reader,Path(path)
        self.history=Path(history) if history is not None else None

    def _anchor(self):
        key=self.reader(self.path,32)
        if type(key) is not bytes or len(key)!=32:
            raise reject()
        return key

    @staticmethod
    def anchor_witness(key):
        return {"schema":1,"key_id":"isolated-test-key","version":1,
                "proof":hmac.new(key,b"pueue-admission/source-fixture-key-continuity-v1",hashlib.sha256).hexdigest()}

    def verify_anchor(self):
        if self.history is None:
            raise reject()
        try:
            key=self._anchor()
            expected=self.anchor_witness(key)
            record=_strict_json(self.reader(self.history/".key-continuity",4096))
            if (type(record) is not dict or set(record)!=set(expected)
                    or any(type(record[k]) is not type(v) for k,v in expected.items())
                    or any(record[k]!=expected[k] for k in ("schema","key_id","version"))
                    or not hmac.compare_digest(record["proof"],expected["proof"])):
                raise reject()
            return key
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise reject() from None

    @staticmethod
    def rotation_witness(anchor,rotated):
        if type(rotated) is not bytes or len(rotated)!=32 or rotated==anchor:
            raise reject()
        tag=hmac.new(_derive(anchor,b"rotation-continuity"),rotated,hashlib.sha256).hexdigest()
        return {"schema":1,"key_id":"isolated-rotated-key","version":2,"proof":tag}

    def _assert_legacy_history(self):
        """No v1 fallback over unknown, incomplete or v2 delivery history."""
        if self.history is None:
            raise reject()
        try:
            fd=os.open(self.history,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                st=os.fstat(fd)
                if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
                    raise reject()
                names=set(os.listdir(fd))
            finally:
                os.close(fd)
            intents={};bounds={};artifacts={}
            for name in names:
                if name==".key-continuity":
                    continue
                if re.fullmatch(r"[0-9a-f]{64}\.intent",name):
                    saved=_strict_json(self.reader(self.history/name,4096))
                    if (type(saved) is not dict or set(saved)!={"schema","token","context"}
                            or type(saved["schema"]) is not int or saved["schema"]!=2
                            or type(saved["token"]) is not str or not _TOKEN.fullmatch(saved["token"])):
                        raise reject()
                    ctx=decode_context(saved["context"])
                    ctx.record()
                    if (ctx.key_version!=1 or ctx.request_alias+".intent"!=name
                            or saved["token"] in intents):
                        raise reject()
                    intents[saved["token"]]=ctx
                elif re.fullmatch(r"[0-9a-f]{32}\.bound",name):
                    saved=_strict_json(self.reader(self.history/name,4096))
                    if (type(saved) is not dict or set(saved)!={"schema","native","context"}
                            or type(saved["schema"]) is not int or saved["schema"]!=2):
                        raise reject()
                    bound=BoundAttempt(Binding(**saved["native"]),decode_context(saved["context"]))
                    bound.aad()
                    if bound.token+".bound"!=name or bound.context.key_version!=1:
                        raise reject()
                    bounds[bound.token]=bound.context
                else:
                    match=re.fullmatch(r"([0-9a-f]{32})\.(sealed|release|invoked|attempt-observed|entered|claimed)",name)
                    if match is None:
                        raise reject()
                    artifacts.setdefault(match[1],set()).add(match[2])
            for token,ctx in bounds.items():
                if token not in intents or _json(ctx.record())!=_json(intents[token].record()) or "sealed" not in artifacts.get(token,()):
                    raise reject()
            if set(artifacts)-set(bounds):
                raise reject()
            diagnostic_dir=self.history.parent/"diagnostics"
            if os.path.lexists(diagnostic_dir):
                fd=os.open(diagnostic_dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:
                    st=os.fstat(fd)
                    if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
                        raise reject()
                    for name in os.listdir(fd):
                        match=re.fullmatch(r"([0-9a-f]{32})\.(?:diagnostic-(?:stdout|stderr|index)|read-permit)",name)
                        if match is None or match[1] not in bounds:
                            raise reject()
                finally:
                    os.close(fd)
            # Reserve-first v1 intent without any payload/binding is the
            # existing registration transaction (including uncertain add).
            # It is not execution authority; the journal/reservation fence
            # prevents duplicate registration and a missing bound holds.
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise reject() from None

    def _rotation(self):
        if self.history is None:
            return None
        witness=self.history/".key-v2-continuity"
        manifest=self.path.parent/"rotation.json"
        # Legacy v1 is permitted ONLY in an unambiguously pre-rotation
        # namespace. The independently durable witness prevents missing
        # selection metadata from silently reverting to v1.
        if not os.path.lexists(witness) and not os.path.lexists(manifest):
            if os.path.lexists(self.path.parent/"test-key-v2"):
                raise reject()
            # Keep the pre-rotation lane only if all surviving delivery
            # metadata can be interpreted as the exact v1 schema. A bound
            # record with its intent missing is not unused space.
            self._assert_legacy_history()
            return None
        try:
            observed=_strict_json(self.reader(witness,4096))
            state=_strict_json(self.reader(manifest,4096))
            if (type(observed) is not dict or set(observed)!={"schema","key_id","version","proof"}
                    or type(observed["schema"]) is not int or observed["schema"]!=1
                    or observed["key_id"]!=self.rotated_id or type(observed["version"]) is not int
                    or observed["version"]!=2 or type(observed["proof"]) is not str
                    or not _SHA.fullmatch(observed["proof"])
                    or type(state) is not dict or set(state)!={"schema","current","keys"}
                    or type(state["schema"]) is not int or state["schema"]!=1
                    or type(state["current"]) is not int or state["current"]!=2
                    or type(state["keys"]) is not list or len(state["keys"])!=2):
                raise reject()
            mapping={}
            for rec in state["keys"]:
                if (type(rec) is not dict or set(rec)!={"key_id","version","status"}
                        or not valid_key_reference(rec["key_id"],rec["version"])
                        or rec["version"] in mapping or rec["status"] not in ("active","locked","revoked")):
                    raise reject()
                mapping[rec["version"]]=rec["status"]
            if set(mapping)!={1,2}:
                raise reject()
            return observed,mapping
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise reject() from None

    def get_decrypt_key(self,key_id,version):
        if not valid_key_reference(key_id,version):
            raise reject()
        try:
            anchor=self._anchor()
            rotation=self._rotation()
            if rotation is None:
                if version!=1:
                    raise reject()
                return anchor
            witness,states=rotation
            if states[1]!="active" or states[version]!="active":
                raise reject()
            if version==1:
                return anchor
            key=self.reader(self.path.parent/"test-key-v2",32)
            expected=self.rotation_witness(anchor,key)
            if not hmac.compare_digest(witness["proof"],expected["proof"]):
                raise reject()
            return key
        except (OSError,ValueError,TypeError,RecursionError):
            raise reject() from None

    def current_encrypt_key(self):
        rotated=self._rotation() is not None
        key_id,version=(self.rotated_id,2) if rotated else (self.key_id,1)
        return KeyMaterial(key_id,version,self.get_decrypt_key(key_id,version))

    def get(self,key_id,version):
        return self.get_decrypt_key(key_id,version)

    def assert_retirable(self,key_id,version):
        """No destructive key operation. Conservatively retain all evidence."""
        if not valid_key_reference(key_id,version) or version==1 or self.history is None:
            raise reject()
        # Pending, completed, malformed, and unknown states all retain the
        # old key while a reference or unresolved durable artifact exists.
        # This mock deliberately does not prove safe history compaction.
        if list(self.history.iterdir()):
            raise reject()
        # This fixed two-generation experiment has no inactive generation
        # with zero references and the mock has no deletion authority.
        raise reject()





from resource_payload import (ManagedLane,ManagedBinding,ManagedAttempt,ManagedContext,CustodyScope,KeyRef,decode_managed_context)

class MockCustody:
    """File-backed test provider for disposable owner namespaces only.

    Test-authorized mutation is separate from the read-only source worker.
    Unknown/locked/missing/replaced generations HOLD. No actual OS custody.
    """
    identity_id="1"*32
    key_id="2"*32
    rotated_id="3"*32
    version=1

    def __init__(self,root,scope,reader,*,writer=False):
        self.root=Path(root)
        self.scope=scope
        self.reader=reader
        self.writer=writer
        scope.record()
        if (self.root.parent.parent!=Path("/tmp").resolve()
                or not self.root.parent.name.startswith("pqenv-")
                or self.root.name!="vault"):
            raise reject()
        with PrivateRecords(root)._directory(): pass

    def _scope(self,scope):
        if scope!=self.scope or scope.record()!=self.scope.record(): raise reject()

    def _read_key(self,name):
        try:
            raw=self.reader(self.root/name,32)
            if type(raw) is not bytes or len(raw)!=32: raise reject()
            return raw
        except (OSError,ValueError,TypeError):
            raise reject() from None

    def identity(self,scope):
        self._scope(scope)
        return KeyMaterial(self.identity_id,1,self._read_key("mock-identity"))

    def _witness(self,key):
        return hmac.new(derive_key(self.identity(self.scope).key,b"mock-rotation"),
                        _json(self.scope.record())+key,hashlib.sha256).hexdigest()

    def _rotation(self):
        try:
            state=_strict_json(self.reader(self.root/"mock-rotation",4096))
        except FileNotFoundError:
            if os.path.lexists(self.root/"mock-key2"): raise reject()
            return False
        except (OSError,ValueError,TypeError,RecursionError):
            raise reject() from None
        if (type(state) is not dict or set(state)!={"schema","proof"}
                or type(state["schema"]) is not int or state["schema"]!=1
                or type(state["proof"]) is not str
                or not hmac.compare_digest(state["proof"],self._witness(self._read_key("mock-key2")))):
            raise reject()
        return True

    def decrypt_key(self,scope,ref):
        self._scope(scope);ref.record()
        rotated=self._rotation()
        if (ref.key_id,ref.version)==(self.key_id,1): name="mock-key1"
        elif rotated and (ref.key_id,ref.version)==(self.rotated_id,2): name="mock-key2"
        else: raise reject()
        if os.path.lexists(self.root/(name+".locked")): raise reject()
        key=self._read_key(name)
        if key==self.identity(scope).key: raise reject()
        return key

    def current_encrypt_key(self,scope):
        self._scope(scope)
        ident,version=(self.rotated_id,2) if self._rotation() else (self.key_id,1)
        return KeyMaterial(ident,version,self.decrypt_key(scope,KeyRef(ident,version)))

    def create(self,scope):
        self._scope(scope)
        if not self.writer: raise reject()
        with PrivateRecords(self.root)._directory() as fd:
            if any(n.startswith("mock-") for n in os.listdir(fd)): raise reject()
            PrivateRecords(self.root)._publish_record(fd,"mock-identity",secrets.token_bytes(32))
            PrivateRecords(self.root)._publish_record(fd,"mock-key1",secrets.token_bytes(32))

    def rotate(self,scope):
        self._scope(scope)
        if not self.writer or self._rotation(): raise reject()
        key=secrets.token_bytes(32)
        with PrivateRecords(self.root)._directory() as fd:
            PrivateRecords(self.root)._publish_record(fd,"mock-key2",key)
            PrivateRecords(self.root)._publish_record(fd,"mock-rotation",_json({"schema":1,"proof":self._witness(key)}))
        return KeyRef(self.rotated_id,2)

    def retire(self,scope,ref):
        self._scope(scope);ref.record()
        raise reject()

    # Old source-only diagnostic harness remains fixture-only. Managed
    # output policy/reader and custody binding will be replaced at stage 2-3.
    def get_decrypt_key(self,key_id,version):
        return self.decrypt_key(self.scope,KeyRef(key_id,version))

    def verify_anchor(self):
        return self.identity(self.scope).key


class MockRouteAuthority:
    """Injected only by the verified disposable source adapter.

    Existing real source worker verifies native/park/resource gates outside
    the common envelope. This callback is not a production authority.
    """
    def __init__(self,lane): self.lane=lane
    def _accept(self,bound):
        ctx=bound.context
        expected=APPROVAL if ctx.route=="direct" else PARK_APPROVAL if ctx.route=="park" else None
        if expected is None: return False
        tag=hmac.new(self.lane._approval_key,_json([ctx.route,ctx.kind,ctx.native_group])+
                     b"\0"+expected.encode(),hashlib.sha256).hexdigest()
        return hmac.compare_digest(tag,ctx.approval)
    def release(self,bound): return self._accept(bound)
    def claim(self,bound,attempt): return self._accept(bound)


class ManagedFixtureLane(ManagedLane):
    def __init__(self,path,scope,provider):
        super().__init__(path,scope,provider)
        self.authority=MockRouteAuthority(self)

    def context(self,request_id,payload,config_digest,policy_digest,*,approval=APPROVAL,
                kind=KIND,disk=DISK,floor=float(FLOOR),group="heavy",key_id=None,key_version=None,
                review_profile="",cloud_ref_digest=""):
        if (approval not in (APPROVAL,PARK_APPROVAL) or review_profile or cloud_ref_digest
                or kind=="deploy"):
            raise reject()
        return super().context(request_id,payload,config_digest,policy_digest,
                    approval_context=approval.encode(),route="park" if approval==PARK_APPROVAL else "direct",
                    kind=kind,disk=disk,floor=floor,group=group)

def is_parked(ctx):
    return ctx.route=="park" if type(ctx) is ManagedContext else ctx.approval==PARK_APPROVAL



class SourceFixture:
    """Explicit native test delivery lane, restricted to isolated source."""
    def __init__(self, rt, ad, worker_spec=None):
        from pathlib import Path
        import subprocess
        import sys
        self.rt, self.ad = rt, ad
        self.root = rt.H.parent
        self.source = Path(__file__).resolve().parent
        self.python = os.path.abspath(sys.executable)
        self.subprocess = subprocess
        self._check_root()
        self.authority_snapshot=None
        self._authority()
        self.fake_identity={}
        self.observed=None
        self.managed=self._managed_mode()
        if worker_spec is not None:
            self.observed=self._observe_attempt(worker_spec)
        if self.managed:
            meta,_=self._authority()
            self.scope=CustodyScope(os.geteuid(),"pueue-admission",meta["queue"])
            self.provider=MockCustody(self.root/"vault",self.scope,self._private)
            self.key_digest=hashlib.sha256(self.provider.identity(self.scope).key).digest()
        else:
            self.provider=IsolatedKeyProvider(self._private,self.root/"vault"/"test-key",self.root/"envelopes")
            key=self.provider.get(self.provider.key_id,self.provider.version)
            self.key_digest=hashlib.sha256(key).digest()
            self._key_history(key,allow_empty=True)
        self.ctx=self.payload=None
        # No ordinary native call can escape from the fixture.
        import resource_park
        rt.P = resource_park.P = str(self.root / "intentionally-unavailable-native-client")
        rt.activate_source_delivery(self)

    def _managed_mode(self):
        marker=self.root/"fixture-managed-v4"
        if not os.path.lexists(marker):
            return False
        if self._private(marker,64)!=b"managed-v4\n":
            raise reject()
        return True

    def _binding_type(self):
        return ManagedBinding if self.managed else Binding

    def _bound(self,native,ctx):
        return ManagedAttempt(native,ctx) if self.managed else BoundAttempt(native,ctx)

    def _check_root(self):
        from pathlib import Path
        rt, root = self.rt, self.root
        if (rt.INSTALLED or not rt.CONFIG.is_default or root.parent != Path("/tmp").resolve()
                or not root.name.startswith("pqenv-") or root.resolve() != root
                or rt.H != root / "home" or Path.home() != rt.H
                or rt.B != rt.H / ".local/bin" or rt.S != rt.H / ".local/state"):
            raise reject()
        for path in (root, rt.H, rt.H / ".local", rt.B, rt.S, root / "vault",
                     root / "envelopes", root / "diagnostics", root / FIXTURE_CWD,
                     *(root / name for name in ("data","run","tmp","conf","cache","state"))):
            st = path.lstat()
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid()
                    or stat.S_IMODE(st.st_mode) != 0o700 or path.resolve() != path):
                raise reject()

    def _private(self, path, limit):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1
                    or not 0 < st.st_size <= limit):
                raise reject()
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            if (len(raw) != st.st_size or after.st_size != st.st_size
                    or after.st_mtime_ns != st.st_mtime_ns or after.st_ctime_ns != st.st_ctime_ns
                    or after.st_nlink != 1):
                raise reject()
            return raw

    def _key_record(self,key):
        return self.provider.anchor_witness(key)

    def _key_history(self,key,*,allow_empty=False):
        root=self.root/"envelopes"
        expected=self._key_record(key)
        try:
            observed=_strict_json(self._private(root/".key-continuity",4096))
        except FileNotFoundError:
            # Absence is not permission to adopt a different key generation
            # if durable envelope/registry/receipt evidence already exists.
            state=self.rt.S
            history=("resource-park-registration.json","resource-park-reconcile.json",
                     "resource-registration-index.json")
            dirs=("resource-parked","resource-waiting","resource-outcomes")
            if (not allow_empty or list(root.iterdir())
                    or list((self.root/"diagnostics").iterdir()) or any(os.path.lexists(state/x) for x in history)
                    or any(os.path.lexists(state/x) and (not (state/x).is_dir() or list((state/x).iterdir())) for x in dirs)
                    or any(p.name.endswith("-lease.json") for p in state.iterdir())):
                raise reject()
            return False
        if (type(observed) is not dict or set(observed)!=set(expected)
                or any(type(observed[k]) is not type(v) for k,v in expected.items())
                or any(observed[k]!=expected[k] for k in ("schema","key_id","version"))
                or not hmac.compare_digest(observed["proof"],expected["proof"])):
            raise reject()
        return True

    def _establish_key(self):
        # Submitter only, under the existing start gate. Workers and
        # dispatchers never create/replace a key or its continuity witness.
        if self.managed:
            current=self._managed_lane()
            if not os.path.lexists(self.root/"envelopes"/".identity-v4"):
                state=self.rt.S
                if (any(os.path.lexists(state/x) for x in (
                        "resource-park-registration.json","resource-park-reconcile.json","resource-registration-index.json"))
                        or any(os.path.lexists(state/x) and (not (state/x).is_dir() or list((state/x).iterdir()))
                               for x in ("resource-parked","resource-waiting","resource-outcomes"))
                        or list((self.root/"diagnostics").iterdir())
                        or any(p.name.endswith("-lease.json") for p in state.iterdir())):
                    raise reject()
            current.initialize()
            return
        key=self.provider.get(self.provider.key_id,self.provider.version)
        if not hmac.compare_digest(hashlib.sha256(key).digest(),self.key_digest):
            raise reject()
        if self._key_history(key,allow_empty=True):
            return
        lane=FixtureLane(self.root/"envelopes",key)
        try:
            with lane.store._directory() as fd:
                lane.store._publish_record(fd,".key-continuity",_json(self._key_record(key)))
        except OSError:
            raise reject() from None
        self._key_history(key)

    def _managed_lane(self):
        if not self._managed_mode():
            raise reject()
        current=self.provider.identity(self.scope)
        if not hmac.compare_digest(hashlib.sha256(current.key).digest(),self.key_digest):
            raise reject()
        return ManagedFixtureLane(self.root/"envelopes",self.scope,self.provider)

    def _current_lane(self):
        if self.managed:
            lane=self._managed_lane()
            lane._continuity()
            return lane
        if self._managed_mode(): raise reject()
        current=self.provider.get(self.provider.key_id,self.provider.version)
        if not hmac.compare_digest(hashlib.sha256(current).digest(),self.key_digest):
            raise reject()
        self._key_history(current)
        return FixtureLane(self.root/"envelopes",current,self.provider)

    def _policy_digest(self):
        import resource_config as rc
        policy = rc._fields(self.rt.CONFIG.policy)
        for key in ("class_caps", "disk_mib", "free_floor_gib", "minimum_disk_mib", "minimum_floor_gib"):
            policy[key] = dict(policy[key])
        policy["thresholds"] = rc._fields(self.rt.CONFIG.policy.thresholds)
        policy["review_profile"] = rc._fields(self.rt.CONFIG.policy.review_profile)
        return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":"),
                                         allow_nan=False).encode("ascii")).hexdigest()

    def _authority(self):
        self._check_root()
        root = self.root
        config = json.dumps({"shared": {"pueue_directory": str(root / "data"),
                            "runtime_directory": str(root / "run"),
                            "unix_socket_path": str(root / "p.sock"),
                            "unix_socket_permissions": 0o700, "pid_path": str(root / "p.pid"),
                            "alias_file": str(root / "aliases.yml"), "use_unix_socket": True}}).encode()
        if self._private(root / "queue.yml", 8192) != config:
            raise reject()
        meta = json.loads(self._private(root / "worker-authority.json", 4096))
        from pathlib import Path
        if (type(meta) is not dict or set(meta)!={"queue","pid","client"}
                or type(meta["queue"]) is not str or not _TOKEN.fullmatch(meta["queue"])
                or type(meta["pid"]) is not int or meta["pid"]<=1
                or type(meta["client"]) is not str):
            raise reject()
        client=Path(meta["client"])
        if (not client.is_absolute() or client.resolve()!=client or client.name!="pueue"):
            raise reject()
        cs=client.lstat()
        if not stat.S_ISREG(cs.st_mode) or not os.access(client,os.X_OK):
            raise reject()
        sock, pidfile = (root / "p.sock").lstat(), (root / "p.pid").lstat()
        if (not stat.S_ISSOCK(sock.st_mode) or sock.st_uid != os.getuid()
                or stat.S_IMODE(sock.st_mode) != 0o700 or not stat.S_ISREG(pidfile.st_mode)
                or pidfile.st_uid != os.getuid() or pidfile.st_nlink!=1):
            raise reject()
        fd=os.open(root/"p.pid",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if ((st.st_dev,st.st_ino)!=(pidfile.st_dev,pidfile.st_ino)
                    or not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid()
                    or st.st_nlink!=1 or not 0<st.st_size<=32
                    or f.read(33).strip()!=str(meta["pid"]).encode()):
                raise reject()
        os.kill(meta["pid"], 0)
        digest=hashlib.sha256(config).hexdigest()
        snapshot=(meta,digest,(sock.st_dev,sock.st_ino),(pidfile.st_dev,pidfile.st_ino),
                  (cs.st_dev,cs.st_ino,cs.st_size,cs.st_mtime_ns,cs.st_ctime_ns))
        if self.authority_snapshot is None:
            self.authority_snapshot=snapshot
        elif self.authority_snapshot!=snapshot:
            raise reject()
        return meta,digest

    def _cli(self, args):
        meta, _ = self._authority()
        root = self.root
        env = {"HOME": str(root / "home"), "PATH": "/usr/bin:/bin", "LC_ALL": "C",
               "SHELL": "/bin/sh", "TMPDIR": str(root / "tmp"),
               **{f"XDG_{name.upper()}_HOME": str(root / folder) for name, folder in (
                   ("config", "conf"), ("data", "data"), ("state", "state"), ("cache", "cache"))},
               "XDG_RUNTIME_DIR": str(root / "run")}
        r = self.subprocess.run([meta["client"], "--config", str(root / "queue.yml"),
                                 "--color", "never", *args], cwd=root, env=env,
                                stdin=self.subprocess.DEVNULL, capture_output=True, timeout=4)
        if r.returncode:
            raise reject()
        return r.stdout

    def _wire_spec(self,token,kind,disk,floor,parked):
        return [self.python,"-B",str(self.source/"resource-submit"),"v2-run",
                "--class",kind,"--token",token,"--disk-mib",str(disk),
                "--min-free-gib",str(float(floor)),*(["--parked","v2"] if parked else []),
                "--fixture-opaque-worker"]

    def _wire(self,token,ctx):
        return self._wire_spec(token,ctx.kind,ctx.disk_mib,ctx.floor_gib,is_parked(ctx))

    def _invocation(self,spec):
        # A worker invocation is itself uncertain execution evidence even
        # if the native status lookup that follows never succeeds. Publish
        # a denial-only marker before that lookup. No token alone authorizes
        # execution. The exact native row/release/claim still gate launch.
        token,kind,disk,floor,parked=spec
        if type(token) is not str or not _TOKEN.fullmatch(token):
            raise reject()
        meta,digest=self._authority()
        record={"schema":1,"token":token,"queue":meta["queue"],"queue_config":digest,
                "kind":kind,"disk_mib":disk,"floor_gib":float(floor),"parked":parked}
        try:
            fd=os.open(self.root/"envelopes",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                st=os.fstat(fd)
                if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
                    raise reject()
                handle=Store._open_new(fd,token+".invoked")
                if (self.root/"fixture-stop-after-invocation-create").exists():
                    os.close(handle)
                    os._exit(75)
                Store._write_private(handle,_json(record))
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            raise reject() from None
        # Simulated lost response AFTER both fsyncs only in this disposable
        # namespace. The invocation fence remains; no automatic retry.
        if (self.root/"fixture-unavailable-native-attempt").exists():
            raise reject()

    def _observe_attempt(self,spec):
        # Before key lookup, after strict private endpoint and exact safe
        # native stub verification. This owner-only one-shot observation
        # is a conservative denial fence, NEVER launch authorization.
        import shlex
        from pathlib import Path
        import resource_waiting as waiting
        token,kind,disk,floor,parked=spec
        if Path.cwd()!=self.root or not self.ad.valid_estimates(kind,disk,floor):
            raise reject()
        self._invocation(spec)
        matches=[]
        for ident,row in self._raw()["tasks"].items():
            if token not in shlex.split(row["command"]):
                continue
            native,words=self._binding(ident,row)
            if (native.token!=token or words!=self._wire_spec(*spec)
                    or row["group"]!=os.environ.get("PUEUE_GROUP")
                    or row["group"] not in self.ad.allowed_groups(kind)
                    or (parked and row["group"]!=self.ad.GROUP[kind])
                    or set(row["status"])!={"Running"}):
                raise reject()
            pair=waiting.native_attempt(row["status"])
            if pair is None:
                raise reject()
            matches.append((native,pair))
        if len(matches)!=1:
            raise reject()
        native,pair=matches[0]
        record=attempt_record(native,pair)
        try:
            fd=os.open(self.root/"envelopes",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                st=os.fstat(fd)
                if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
                    raise reject()
                # O_EXCL and fsync; even an incomplete marker remains HOLD.
                Store._write_private(Store._open_new(fd,token+".attempt-observed"),_json(record))
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            raise reject() from None
        return native,pair

    def _virtual(self,token,ctx,payload):
        return [str(self.rt.B/"resource-submit"),"v2-run","--class",ctx.kind,
                "--token",token,"--disk-mib",str(ctx.disk_mib),"--min-free-gib",
                str(float(ctx.floor_gib)),*(["--parked","v2"] if is_parked(ctx) else []),
                *(["--review-profile",ctx.review_profile] if ctx.review_profile else []),
                *(["--cloud-run-ref-digest",ctx.cloud_ref_digest] if ctx.cloud_ref_digest else []),
                "--",*map(os.fsdecode,payload.argv)]

    def _raw(self):
        return json.loads(self._cli(["status","--json"]))

    def _binding(self,ident,row):
        import shlex
        meta,digest=self._authority()
        if (type(row.get("id")) is not int or str(row["id"])!=ident
                or row.get("command")!=row.get("original_command")
                or row.get("path")!=str(self.root) or row.get("label")!=NATIVE_LABEL
                or type(row.get("status")) is not dict or len(row["status"])!=1
                or next(iter(row["status"])) not in ("Stashed","Queued","Running","Paused","Done")):
            raise reject()
        words=shlex.split(row["command"])
        if "--token" not in words or words.count("--token")!=1:
            raise reject()
        token=words[words.index("--token")+1]
        bind=self._binding_type()(meta["queue"],token,ident,row["created_at"],digest)
        bind.aad()
        return bind,words

    def _fake_executable(self,path,action):
        import shlex
        expected=("#!/bin/sh\nexec "+shlex.join([self.python,"-B",
            str(self.source/"tools/native-pueue-payload-envelope-poc.py"),action])+' "$@"\n').encode()
        parent=path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.getuid()
                or stat.S_IMODE(parent.st_mode)!=0o700 or path.resolve()!=path):
            raise reject()
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            identity=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid()
                    or stat.S_IMODE(st.st_mode)!=0o700 or st.st_nlink!=1
                    or st.st_size!=len(expected) or stream.read(len(expected)+1)!=expected
                    or identity(os.fstat(stream.fileno()))!=identity(st)):
                raise reject()
            old=self.fake_identity.setdefault(str(path),identity(st))
            if old!=identity(st):
                raise reject()

    def _deploy_command(self):
        return ["gcloud","run","deploy",FIXTURE_DEPLOY_SERVICE,"--project",FIXTURE_DEPLOY_PROJECT,
                "--region",FIXTURE_DEPLOY_REGION,"--source",".","--no-traffic"]

    def _validate_payload(self,p,*,review_profile="",cloud_ref_digest="",cloud_refs=False):
        from pathlib import Path
        _encode_payload(p)
        if (not p.label.startswith(FIXTURE_LABEL.encode()) or len(p.label)>256
                or len(p.argv)>32 or any(len(x)>1024 for x in p.argv)
                or any(len(v)>4096 for v in p.env.values())):
            raise reject()
        cwd=Path(os.fsdecode(p.cwd)); st=cwd.lstat()
        if (cwd.parent!=self.root or not cwd.name.startswith(FIXTURE_CWD) or cwd.resolve()!=cwd
                or not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700):
            raise reject()
        cmd=list(map(os.fsdecode,p.argv))
        if review_profile:
            if (review_profile!=self.ad.REVIEW_PROFILE or not self.ad.readonly_command(cmd)
                    or cmd[-1]!=FIXTURE_REVIEW_PROMPT or p.env!=FIXTURE_ENV):
                raise reject()
            self._fake_executable(self.rt.B/"codex","--fixture-codex")
        elif cloud_ref_digest or cloud_refs:
            expected_env={**FIXTURE_ENV,b"PATH":os.fsencode(self.root/"fake-sdk"),
                          b"HOME":os.fsencode(self.root/"home")}
            if cmd!=self._deploy_command() or p.env!=expected_env:
                raise reject()
            self._fake_executable(self.root/"fake-sdk"/"gcloud","--fixture-gcloud")
        elif cmd[0]==str(self.rt.B/"resource-owned-helper"):
            script=str(self.source/"tools/native-pueue-owned-helper.py")
            allowed=[str(self.rt.B/"resource-owned-helper"),"--helper",self.python,"-B",script,
                     "--helper-run","SEALED_SYNTHETIC_HELPER_ARG","--",
                     self.python,"-B",script,"--main-run","SEALED_SYNTHETIC_MAIN_ARG"]
            cooperative=list(allowed);cooperative[1]="--cooperative-helper";cooperative[5]="--cooperative-launch"
            if cmd not in (allowed,cooperative) or p.env!=FIXTURE_ENV or cwd!=self.root/(FIXTURE_CWD+"-generic"):
                raise reject()
        else:
            prefix=tuple(map(os.fsencode,(self.python,"-B",
                        str(self.source/"tools/native-pueue-payload-envelope-poc.py"))))
            if (p.argv[:3]!=prefix or len(p.argv)<4 or p.argv[3] not in (b"--payload",b"--payload-generic",b"--payload-diagnostics")
                    or set(p.env)!=set(FIXTURE_ENV) or p.env[b"LC_ALL"]!=b"C"
                    or p.env[b"PYTHONCOERCECLOCALE"]!=b"0"):
                raise reject()
            if p.argv[3]==b"--payload" and (p.argv[4:]!=FIXTURE_ARGS or p.env!=FIXTURE_ENV
                                            or cwd!=self.root/FIXTURE_CWD):
                raise reject()
        return p

    def execution_environment(self):
        return self.prepared.env

    def _fixture_ref_digest(self,p):
        import resource_cloud_run as cloud_run
        from pathlib import Path
        self._validate_payload(p,cloud_refs=True)
        cmd=list(map(os.fsdecode,p.argv))
        expected_root=self.rt.S/"resource-cloud-run-refs"
        if cloud_run.ROOT!=expected_root or expected_root.resolve()!=expected_root:
            raise reject()
        # The exact fixture command and typed reference option validation
        # are the authorization boundary, not substring heuristics.
        filename=cloud_run.check_command(cmd)
        digest,_=cloud_run.read_bindings(filename,Path(os.fsdecode(p.cwd)),protected=True)
        return digest

    def _validate_context(self,ctx,row):
        ctx.record()
        if (ctx.manager_config!=self.rt.CONFIG.identity_digest or ctx.policy!=self._policy_digest()
                or ctx.native_group!=row["group"]
                or not self.ad.valid_estimates(ctx.kind,ctx.disk_mib,ctx.floor_gib)):
            raise reject()

    def _inspect_row(self,ident,row):
        native,words=self._binding(ident,row)
        current=self._current_lane()
        bound=current.bound_attempt(native)
        self._validate_context(bound.context,row)
        if words!=self._wire(native.token,bound.context):
            raise reject()
        return bound,self._validate_payload(current.inspect(bound),review_profile=bound.context.review_profile,
                                            cloud_ref_digest=bound.context.cloud_ref_digest)

    def _native(self,raw,token,ctx,phase):
        import shlex
        matches=[]
        for ident,row in raw["tasks"].items():
            if token not in shlex.split(row["command"]):
                continue
            native,words=self._binding(ident,row)
            self._validate_context(ctx,row)
            if native.token!=token or words!=self._wire(token,ctx) or set(row["status"])!={phase}:
                raise reject()
            if phase=="Stashed" and row["status"]!={"Stashed":{"enqueue_at":None}}:
                raise reject()
            matches.append((native,row))
        if len(matches)!=1:
            raise reject()
        return matches[0]

    def snapshot(self,raw=None):
        # Explicit source-only dual representation. A legacy row is never
        # converted or enqueued here; existing admission sees it unchanged.
        import shlex
        raw=self._raw() if raw is None else raw;rows={}
        for ident,row in raw["tasks"].items():
            if (type(row.get("id")) is not int or str(row["id"])!=ident or "_source_opaque" in row
                    or type(row.get("status")) is not dict or len(row["status"])!=1
                    or type(row.get("command")) is not str):
                raise reject()
            words=shlex.split(row["command"])
            opts=words[:words.index("--")] if "--" in words else words
            marked="--fixture-opaque-worker" in opts
            prefix=words[:4]==[self.python,"-B",str(self.source/"resource-submit"),"v2-run"]
            if not (marked or prefix or row.get("label")==NATIVE_LABEL):
                rows[ident]=row
                continue
            if not marked or not prefix:
                raise reject()
            bound,payload=self._inspect_row(ident,row)
            virtual=self._virtual(bound.token,bound.context,payload)
            projected=shlex.join(virtual)
            rows[ident]={**row,"command":projected,"original_command":projected,
                         "path":os.fsdecode(payload.cwd),"_source_opaque":bound.token}
        return {**raw,"tasks":rows}

    def sample(self):
        return (10 if (self.root/"fixture-low-headroom").exists() else 30,1,(1,1))

    def telemetry_digests(self,row,argv):
        if not row.get("_source_opaque"):
            raise reject()
        return self._current_lane().telemetry_digests(row,argv)

    def diagnostics(self):
        from resource_payload_diagnostics import Capture
        self._current_lane()
        return Capture(self.root/"diagnostics",self.provider,self.bound,self.attempt,
                       key_guard=self._current_lane,prepare_hook=self._diagnostic_prepare_hook,
                       fail_publish=(self.root/"fixture-diagnostics-fail-publish").exists())

    def _diagnostic_prepare_hook(self):
        # Only exact disposable source fixtures invoke these faults.
        if (self.root/"fixture-diagnostics-prepare-fail").exists():
            raise reject()
        if (self.root/"fixture-diagnostics-prepare-signal").exists():
            import signal
            os.kill(os.getpid(),signal.SIGTERM)
        if (self.root/"fixture-diagnostics-prepare-fence").exists():
            fd=os.open(self.rt.S,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                Store._write_private(Store._open_new(fd,"resource-fixture-diagnostics-emergency.json"),b"fixture fence\n")
                os.fsync(fd)
            finally:
                os.close(fd)

    def fingerprint(self,row):
        if not row.get("_source_opaque"):
            return self.ad.command_digest(row)
        return self._current_lane().fingerprint(row)

    def request_hash(self,kind,label,disk,floor,cmd,cwd):
        if self.ctx is None or not is_parked(self.ctx):
            raise reject()
        p=Payload(tuple(map(os.fsencode,cmd)),os.fsencode(cwd),self.payload.env,os.fsencode(label))
        if ((kind,disk,float(floor))!=(self.ctx.kind,self.ctx.disk_mib,self.ctx.floor_gib)
                or p!=self.payload):
            raise reject()
        return self._current_lane().request_digest(self.ctx)

    def _add(self,token,ctx,payload):
        self.rt.ensure_current_config()
        current=self._current_lane()
        current.reserve(ctx,token)
        before=datetime.now().astimezone()
        ident=self._cli(["add","--stashed","--group",ctx.native_group,"--label",NATIVE_LABEL,
                        "--print-task-id","--escape","--",*self._wire(token,ctx)]).strip().decode("ascii")
        bind,row=self._native(self._raw(),token,ctx,"Stashed")
        if (bind.task_id!=ident or not before<=datetime.fromisoformat(bind.created_at)<=datetime.now().astimezone()):
            raise reject()
        current.bind_stashed(self._bound(bind,ctx),payload)
        if (self.root/"fixture-drop-add-ack").exists():
            raise self.subprocess.TimeoutExpired("isolated add",3)
        return bind

    def add_parked(self,token,kind,label,disk,floor,cmd,cwd,argv):
        self.request_hash(kind,label,disk,floor,cmd,cwd)
        if argv!=self._virtual(token,self.ctx,self.payload):
            raise reject()
        return self._add(token,self.ctx,self.payload).task_id

    def _release(self,bind,ctx):
        self.rt.ensure_current_config()
        fresh,_=self._native(self._raw(),bind.token,ctx,"Stashed")
        if fresh!=bind or (self.root/"fixture-stop-before-release").exists():
            raise reject()
        self.rt.ensure_current_config()
        current=self._current_lane()
        current.authorize_release(self._bound(bind,ctx))
        self._cli(["enqueue",bind.task_id])
        if (self.root/"fixture-drop-enqueue-ack").exists():
            raise self.subprocess.TimeoutExpired("isolated enqueue",3)

    def _verify_park_record(self,rec,bound,row,phases):
        ctx=bound.context
        current=self._current_lane()
        if (not is_parked(ctx) or rec.get("phase") not in phases
                or rec.get("authorized") is not True or rec.get("token")!=bound.token
                or rec.get("id")!=bound.native.task_id or rec.get("task_created_at")!=bound.native.created_at
                or rec.get("request_id")!=ctx.request_alias or rec.get("request_hash")!=current.request_digest(ctx)
                or rec.get("fingerprint")!=current.fingerprint(row)):
            raise reject()

    def enqueue_parked(self,ident):
        import resource_park as park
        snap=self.snapshot();row=snap["tasks"][ident]
        rec=park.read()[ident]
        raw=self._raw()["tasks"][ident]
        bound,payload=self._inspect_row(ident,raw)
        self._verify_park_record(rec,bound,row,("dispatching",))
        self._release(bound.native,bound.context)

    def submit(self,kind,label,cmd,disk,floor,request_id=None,review_profile="",cloud_refs=False):
        import resource_park as park
        from pathlib import Path
        if not self.ad.valid_estimates(kind,disk,floor):
            raise reject()
        cwd=Path.cwd()
        env={k:os.environb[k] for k in FIXTURE_ENV}
        if cloud_refs:
            env[b"PATH"]=os.environb[b"PATH"]
            env[b"HOME"]=os.environb[b"HOME"]
        payload=Payload(tuple(map(os.fsencode,cmd)),os.fsencode(cwd),env,os.fsencode(label))
        self._validate_payload(payload,review_profile=review_profile,cloud_refs=cloud_refs)
        ref_digest=self._fixture_ref_digest(payload) if cloud_refs else ""
        if request_id is not None and (not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",request_id)
                or re.search(r"(?i)^(?:sk-|ghp_|github_pat_|xox[baprs]-|AKIA|ASIA)",request_id)):
            raise reject()
        with self.rt.Gate(wait=2),park.tick_budget(seconds=15):
            self.rt.ensure_current_config()
            snap=self.snapshot()
            if not self.ad.group_ok(snap):
                raise reject()
            if request_id is None and any(row.get("_source_opaque") for row in snap["tasks"].values()):
                raise reject()  # direct fixture has one deliberately bounded opaque request
            group=self.ad.GROUP[kind] if request_id is not None else self.ad.submit_group(kind,snap)
            self._establish_key()
            lane=self._current_lane()
            self.ctx=lane.context(os.fsencode(request_id) if request_id is not None else FIXTURE_REQUEST,
                    payload,self.rt.CONFIG.identity_digest,self._policy_digest(),
                    approval=PARK_APPROVAL if request_id is not None else APPROVAL,
                    kind=kind,disk=disk,floor=float(floor),group=group,
                    key_id=self.provider.key_id,key_version=self.provider.version,review_profile=review_profile,
                    cloud_ref_digest=ref_digest)
            self.ctx=lane.select_key(self.ctx)
            self.payload=payload
            if request_id is not None:
                ident=park.auto_intake(kind,label,disk,float(floor),cmd,cwd,snap,request_id=self.ctx.request_alias)
                if ident is None:
                    raise reject()
            else:
                bind=self._add(secrets.token_hex(16),self.ctx,payload)
                self._release(bind,self.ctx)
                ident=bind.task_id
        print(ident,flush=True)
        return 0

    def tick(self):
        import resource_park as park
        ident=park.tick()
        if ident is not None:
            print(ident,flush=True)
        return 0

    def worker(self,token,main,kind,disk,floor,parked):
        import sys
        from pathlib import Path
        import resource_waiting as waiting
        if Path.cwd()!=self.root:
            raise reject()
        matches=[]
        for ident,row in self._raw()["tasks"].items():
            import shlex
            if token in shlex.split(row["command"]):
                bound,prepared=self._inspect_row(ident,row)
                matches.append((bound,prepared,row))
        if len(matches)!=1:
            raise reject()
        bound,prepared,row=matches[0];ctx=bound.context
        if (bound.token!=token or (kind,disk,float(floor))!=(ctx.kind,ctx.disk_mib,ctx.floor_gib)
                or parked!=(is_parked(ctx)) or set(row["status"])!={"Running"}):
            raise reject()
        self._current_lane().verify_release(bound)
        attempt=waiting.native_attempt(row["status"])
        if attempt is None or self.observed!=(bound.native,attempt):
            raise reject()
        self._current_lane().enter(bound,attempt)
        self.ctx,self.payload,self.bound,self.prepared,self.attempt=ctx,prepared,bound,prepared,attempt
        self.rt.ensure_current_config()
        os.chdir(prepared.cwd)
        sys.argv=self._virtual(token,ctx,prepared)
        return main(self)

    def deploy_launch(self,argv):
        # The virtual argv keeps the original typed SDK command for the
        # existing worker validation. The actual source-only executable
        # is ALWAYS the absolute, checked fake SDK; PATH lookup cannot
        # fall back to a host gcloud if the fixture disappears.
        if not self.ctx.cloud_ref_digest or not argv or argv[0]!="gcloud":
            raise reject()
        self._validate_payload(self.prepared,cloud_ref_digest=self.ctx.cloud_ref_digest)
        return [str(self.root/"fake-sdk"/"gcloud"),*argv[1:]]

    def project(self):
        import resource_waiting as waiting
        raw=self._raw()
        fresh,row=self._native(raw,self.bound.token,self.ctx,"Running")
        if fresh!=self.bound.native or waiting.native_attempt(row["status"])!=self.attempt:
            raise reject()
        return self.snapshot(raw)["tasks"][fresh.task_id]

    def claim(self):
        self.rt.ensure_current_config()
        row=self.project()
        if self.bound.context!=self.ctx or self._policy_digest()!=self.ctx.policy:
            raise reject()
        if is_parked(self.ctx):
            import resource_park as park
            park.worker_authorized(self.bound.native.task_id,row,list(map(os.fsdecode,self.prepared.argv)),
                                   self.ctx.kind,self.bound.token)
            self._verify_park_record(park.read()[self.bound.native.task_id],self.bound,row,
                                     ("dispatching","dispatched"))
        self._validate_payload(self.prepared,review_profile=self.ctx.review_profile,cloud_ref_digest=self.ctx.cloud_ref_digest)
        if self.ctx.cloud_ref_digest and self._fixture_ref_digest(self.prepared)!=self.ctx.cloud_ref_digest:
            raise reject()
        current=self._current_lane()
        current.verify_entered(self.bound,self.attempt)
        actual=(current.consume(self.bound,self.prepared,self.attempt) if self.managed else current.consume(self.bound,self.prepared))
        if actual!=self.payload or os.fsencode(os.getcwd())!=actual.cwd:
            raise reject()
        if (self.root/"fixture-stop-after-claim").exists():
            # The disposable native worker deliberately disappears without
            # normal supervision cleanup after the durable claim.
            os._exit(75)

# Genuine protected transport test adapter. Its endpoint is the actual
# packaged ConfiguredEndpoint; only custody, synthetic inputs, SDK and
# resource sample/fault injection are test-specific.
from resource_delivery import NativeDelivery,ConfiguredEndpoint

# Exact physical Guard floor for the tiny, harmless legacy heavy/review
# source fixtures. The package never ships this fixture; v2 park retains 15.
LEGACY_PHYSICAL_FLOOR_GIB=10
LEGACY_PRIMARY_CODE="from pathlib import Path;import time;Path('primary-started').write_text('started');end=time.monotonic()+55\nwhile not Path('primary-release').exists() and time.monotonic()<end:time.sleep(.05)"


class ProtectedFixtureEndpoint(ConfiguredEndpoint):
    def __init__(self,rt,ad):
        import subprocess,sys
        root=rt.H.parent
        self.fixture=SourceFixture.__new__(SourceFixture)
        f=self.fixture;f.rt,f.ad=rt,ad;f.root=root
        f.source=Path(__file__).resolve().parent
        f.python=os.path.abspath(sys.executable)
        f.subprocess=subprocess;f.fake_identity={};f.authority_snapshot=None
        f._check_root()
        if f._private(root/"fixture-protected-v4",64)!=b"protected-v4\n":raise reject()
        super().__init__(rt,ad,root,(f.python,"-B",str(f.source/"resource-submit")),("--fixture-protected",))

    def verify(self):
        self.fixture._check_root()
        if self.private(self.root/"fixture-protected-v4",64)!=b"protected-v4\n":raise reject()
        return super().verify()

    def legacy_cwd(self,cwd):
        path=Path(cwd)
        if path not in (self.root,self.root/"legacy-work"):
            raise reject()
        st=path.lstat()
        if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o700 or st.st_uid!=os.geteuid() or path.resolve()!=path:
            raise reject()

    def legacy_preflight(self,kind,label,cmd,cwd):
        self.legacy_cwd(cwd)
        if (kind!="unit" or label!="legacy-fixture-park" or cmd!=["/usr/bin/true"]
                or Path(cwd)!=self.root/"legacy-work"):raise reject()

    def raw_enqueue_allowed(self,row):
        words=shlex.split(row["command"])
        self.legacy_preflight("unit",row.get("label"),words[words.index("--")+1:],row.get("path"))
        if words[:2]!=[str(self.rt.B/"resource-submit"),"v2-run"] or "--parked" not in words[:words.index("--")]:
            raise reject()

    def legacy_add(self,kind,label,argv,cwd):
        self.legacy_preflight(kind,label,argv[argv.index("--")+1:],cwd)
        return super().legacy_add(kind,label,argv,cwd)

    def raw_worker_allowed(self,args,cmd):
        self.legacy_cwd(Path.cwd())
        raw=json.loads(self.call(["status","--json"]))
        fixture_floor=LEGACY_PHYSICAL_FLOOR_GIB if args.kind in ("heavy-run","review-run") else 15.0
        if (not args.token or not _TOKEN.fullmatch(args.token) or args.min_free_gib!=fixture_floor
                or args.request_id or args.alongside or args.memory_mib is not None or args.reason):raise reject()
        matches=[]
        for ident,row in raw["tasks"].items():
            words=shlex.split(row["command"])
            if words[:2]!=[str(self.rt.B/"resource-submit"),args.kind] or "--" not in words:continue
            opts=words[2:words.index("--")]
            if opts.count("--token")!=1 or opts[opts.index("--token")+1:opts.index("--token")+2]!=[args.token]:continue
            if (set(row["status"])!={"Running"} or row["path"]!=str(Path.cwd())
                    or row["command"]!=row["original_command"] or words[words.index("--")+1:]!=cmd):
                raise reject()
            matches.append(row)
        if len(matches)!=1:raise reject()
        row=matches[0]
        if args.kind=="v2-run":
            self.legacy_preflight(args.job_class,row["label"],cmd,Path.cwd())
            if args.parked!="v2" or args.disk_mib!=512 or row["group"]!="unit" or args.review_profile or args.cloud_run_ref_digest:
                raise reject()
        elif args.kind=="review-run":
            if row["group"]!="default" or row["label"]!="legacy-review" or cmd!=["/usr/bin/true"]:raise reject()
        elif args.kind=="heavy-run":
            if (row["group"]!="heavy" or row["label"]!="legacy-heavy-primary"
                    or cmd!=[self.fixture.python,"-B","-c",LEGACY_PRIMARY_CODE]):raise reject()
        else:raise reject()

    def native_env(self):
        env=super().native_env()
        env["PATH"]="/usr/bin:/bin"
        return env

    def _legacy_fixture_payload(self,payload):
        return (payload.argv==(b"/usr/bin/true",) and payload.cwd==os.fsencode(self.root/"legacy-work")
                and payload.label==b"legacy-fixture-park" and payload.env==FIXTURE_ENV and not payload.route_options)

    def preflight_payload(self,payload,route,profile,cloud_refs):
        if route=="park" and not profile and not cloud_refs and self._legacy_fixture_payload(payload):return
        self.fixture._validate_payload(replace(payload,route_options=()),review_profile=profile,cloud_refs=cloud_refs)

    def payload_allowed(self,payload,ctx):
        # Only exact harmless source drivers/absolute fake SDK, including
        # generic synthetic bytes. Route options are encrypted separately.
        p=replace(payload,route_options=())
        self.fixture._validate_payload(p,review_profile=ctx.review_profile,cloud_ref_digest=ctx.cloud_ref_digest)
        if ctx.route=="parallel":
            if len(payload.route_options)!=4 or not payload.route_options[0].startswith(b"SEALED_SYNTHETIC_REASON_CANARY"):
                raise reject()
        return True

    def output_settings(self):
        from resource_output import OutputPolicy,ensure_dir,file_id,read_at,DIAGNOSTIC,MAGIC
        marker=self.root/"fixture-output-v5"
        if not os.path.lexists(marker):
            if getattr(self,"_output_policy_pin",None) is not None or any(os.path.lexists(self.root/name) for name in ("output-control","output-exports")):
                raise reject()
            # Surviving v5 envelope is independent denial-only activation
            # history, even if marker and control/export dirs disappeared.
            from resource_diagnostics import _MAGIC as legacy_magic
            with PrivateRecords(self.root/"diagnostics")._directory() as fd:
                for name in os.listdir(fd):
                    if not DIAGNOSTIC.fullmatch(name):raise reject()
                    raw,_=read_at(fd,name)
                    if raw.startswith(MAGIC) or not raw.startswith(legacy_magic):raise reject()
            return None
        before=file_id(marker.lstat());mode=self.private(marker,64)
        if mode not in (b"output-v5\n",b"output-v5-small\n") or before!=file_id(marker.lstat()):raise reject()
        control=ensure_dir(self.root/"output-control")
        exports=ensure_dir(self.root/"output-exports")
        def directory_id(path):
            st=path.lstat()
            return st.st_dev,st.st_ino,st.st_uid,st.st_mode
        pin=(before,mode,directory_id(control),directory_id(exports))
        if getattr(self,"_output_policy_pin",pin)!=pin:raise reject()
        self._output_policy_pin=pin
        def fixture_clock():
            import time
            path=self.root/"fixture-output-clock"
            if not os.path.lexists(path):return time.time()
            raw=self.private(path,32).decode("ascii")
            if not re.fullmatch(r"[1-9][0-9]{0,11}",raw):raise reject()
            return int(raw)
        return OutputPolicy(budget=65536 if mode==b"output-v5-small\n" else 32*1024*1024),control,exports,fixture_clock

    def sample(self,ad):return self.fixture.sample()

    def parallel_sample(self):
        free,pressure,load=self.fixture.sample()
        return pressure,load[0],float(free),4096

    def deploy_launch(self,argv,payload,ctx):
        if ctx.route!="cloud-run" or argv[0]!="gcloud":raise reject()
        self.fixture._validate_payload(payload,cloud_ref_digest=ctx.cloud_ref_digest)
        return [str(self.root/"fake-sdk"/"gcloud"),*argv[1:]]

    def environment(self,cloud_refs=False):
        env={k:os.environb[k] for k in FIXTURE_ENV}
        if cloud_refs:
            env[b"PATH"]=os.environb[b"PATH"];env[b"HOME"]=os.environb[b"HOME"]
        return env


class ProtectedSourceTransport(NativeDelivery):
    def __init__(self,rt,ad,worker_spec=None):
        endpoint=ProtectedFixtureEndpoint(rt,ad)
        scope=CustodyScope(os.geteuid(),"pueue-admission",endpoint.queue)
        provider=MockCustody(endpoint.root/"vault",scope,endpoint.private)
        super().__init__(rt,ad,endpoint,provider,scope,endpoint.root/"envelopes",endpoint.root/"diagnostics",
                         worker_spec=worker_spec)
        import resource_park
        rt.P=resource_park.P=str(endpoint.root/"intentionally-unavailable-native-client")
        rt.activate_source_delivery(self)
        # Exact isolated native fixture only: die after the real durable
        # direct-payload reap, without the supervisor's normal pipe close.
        marker=endpoint.root/"fixture-owned-helper-crash"
        if marker.is_file() and endpoint.private(marker,32)==b"crash-after-reap\n":
            import resource_waiting as waiting
            original=waiting.record_payload_exit
            def crash_after_reap(state,attempt,child_pid,code):
                original(state,attempt,child_pid,code)
                if code==0 and (state/"resource-outcomes"/(attempt["token"]+"-helper-intent.json")).is_file():
                    os._exit(75)
            waiting.record_payload_exit=crash_after_reap

    def new_token(self):
        marker=self.endpoint.root/"fixture-force-token"
        if os.path.lexists(marker):
            token=self.endpoint.private(marker,32).decode("ascii")
            if not _TOKEN.fullmatch(token):raise reject()
            return token
        return super().new_token()

    def diagnostics(self):
        capture=super().diagnostics()
        if (self.endpoint.root/"fixture-output-revoke-on-publication").exists():
            original=capture.vault.publish
            def revoked(records):
                (self.endpoint.root/"fixture-output-v5").unlink()
                return original(records)
            capture.vault.publish=revoked
        if (self.endpoint.root/"fixture-protected-diagnostic-partial").exists():
            from unittest.mock import patch
            original=capture.vault.publish
            publish=PrivateRecords._publish_record
            def fault(store,fd,name,value):
                if name.endswith(".diagnostic-stderr"):raise OSError("synthetic diagnostic publication loss")
                return publish(store,fd,name,value)
            def partial(records):
                with patch.object(PrivateRecords,"_publish_record",fault):
                    return original(records)
            capture.vault.publish=partial
        return capture

    def payload_environment(self,cloud_refs=False):
        return self.endpoint.environment(cloud_refs)

    def after_add(self):
        if (self.endpoint.root/"fixture-drop-add-ack").exists():
            raise self.endpoint.subprocess.TimeoutExpired("isolated add",3)

    def after_enqueue(self):
        if (self.endpoint.root/"fixture-drop-enqueue-ack").exists():
            raise self.endpoint.subprocess.TimeoutExpired("isolated enqueue",3)

    def pre_release(self,bound):
        if (self.endpoint.root/"fixture-stop-before-release").exists():raise reject()

    def invocation_fault(self,handle):
        if (self.endpoint.root/"fixture-stop-after-invocation-create").exists():
            os.close(handle);os._exit(75)

    def after_invocation(self):
        if (self.endpoint.root/"fixture-unavailable-native-attempt").exists():raise reject()

    def after_claim(self):
        if (self.endpoint.root/"fixture-stop-after-claim").exists():os._exit(75)


def protected_fixture_observer(rt,ad):
    # Installed package never imports this module. The marker is only
    # meaningful in the exact disposable private source namespace.
    if rt.INSTALLED or rt.SOURCE_DELIVERY is not None:return None
    root=rt.H.parent
    if root.parent!=Path("/tmp").resolve() or not root.name.startswith("pqenv-"):
        return None
    if not rt.protected_fixture_needs_observer():return None
    return ProtectedSourceTransport(rt,ad)
