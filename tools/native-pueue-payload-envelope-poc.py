#!/usr/bin/env python3
"""Compare synthetic raw vs. opaque payloads on disposable Pueue 4.0.5."""
import argparse
import base64
from contextlib import contextmanager
from dataclasses import replace
import gzip
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
import traceback

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from resource_payload_fixture import Binding, Payload, PayloadUnavailable, Store

HERE = Path(__file__).resolve()
PYTHON = os.path.abspath(sys.executable)  # Keep the disposable venv.
HOST_TMP = Path("/tmp").resolve()
HARNESS = runpy.run_path(str(HERE.with_name("native-pueue-restart.py")))
NativeQueue, executable, require, wait_for = (
    HARNESS[name] for name in ("NativeQueue", "executable", "require", "wait_for")
)
GENERIC_LABEL = "opaque-payload-fixture"
RAW_ARG = "RAW_SYNTHETIC_ARG_CANARY"
RAW_LABEL = "RAW_SYNTHETIC_LABEL_CANARY"
RAW_ENV = "RAW_SYNTHETIC_ENV_CANARY"
RAW_CWD = "RAW_SYNTHETIC_CWD_CANARY"
CWD = "SEALED_SYNTHETIC_CWD_CANARY"
ARGS = (b"", b"SEALED_SYNTHETIC_ARG_CANARY", b"--token=synthetic\n \xff ' $PATH",
        "日本語".encode("utf-8"))
ENV = {
    b"LC_ALL": b"C",
    b"PYTHONCOERCECLOCALE": b"0",
    b"ENVELOPE_TEST_VALUE": b"SEALED_SYNTHETIC_ENV_CANARY",
    b"ENVELOPE_TEST_EMPTY": b"",
}
STDOUT = b"SEALED_CHILD_STDOUT_CANARY"
STDERR = b"SEALED_CHILD_STDERR_CANARY"
DENIED = (CWD.encode(), ARGS[1], ENV[b"ENVELOPE_TEST_VALUE"], STDOUT, STDERR)


def private_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def read_private(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src:
        info = os.fstat(src.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and info.st_size <= limit, "invalid isolated fixture file")
        result = src.read(limit + 1)
        require(len(result) == info.st_size, "invalid isolated fixture file size")
        return result


def fixture_root(root):
    info = root.lstat()
    require(root.parent == HOST_TMP and root.name.startswith("pqenv-")
            and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "not an owned fixture directory")


def wire(token):
    # No payload path, argv, env, review metadata, or key is in the stub.
    return [PYTHON, "-B", str(HERE), "--worker", token]


def config_digest(root):
    data = HARNESS["config_payload"](root)
    HARNESS["check_private_config"](root / "queue.yml", data)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def native_identity(row, root, token):
    # Pinned native wire; malformed authority data is not a fallback.
    return (
        row["group"] == "default" and row["path"] == str(root)
        and row["label"] == GENERIC_LABEL
        and shlex.split(row["command"]) == wire(token)
        and shlex.split(row["original_command"]) == wire(token)
    )


def fixture_worker(token):
    root = Path.cwd()
    fixture_root(root)
    require(Path.home() == root / "home", "non-isolated worker home")
    config = root / "queue.yml"
    digest = config_digest(root)
    bootstrap = json.loads(read_private(root / "worker-authority.json", 4096))
    require(HARNESS["endpoint_owned"](root / "p.sock", root / "p.pid", bootstrap["pid"]),
            "isolated endpoint is not owned by the test daemon")
    status = subprocess.run(
        [bootstrap["client"], "--config", str(config), "--color", "never", "status", "--json"],
        cwd=root, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=4,
    )
    rows = json.loads(status.stdout)["tasks"]
    for ident, row in rows.items():
        require(type(row["id"]) is int and str(row["id"]) == ident
                and isinstance(row["status"], dict) and len(row["status"]) == 1,
                "invalid isolated native row identity or status")
    matches = [(ident, row) for ident, row in rows.items()
               if "Running" in row["status"] and row["label"] == GENERIC_LABEL
               and native_identity(row, root, token)]
    require(len(matches) == 1, "could not match one running isolated task")
    task_id, row = matches[0]
    require(type(row["id"]) is int and str(row["id"]) == task_id,
            "isolated native task key mismatch")
    binding = Binding(bootstrap["queue"], token, task_id, row["created_at"], digest)
    payload = Store(root / "envelopes", read_private(root / "vault" / "test-key", 32)).claim(binding)
    expected = Payload(tuple(map(os.fsencode, [PYTHON, "-B", str(HERE), "--payload"])) + ARGS,
                       os.fsencode(root / CWD), ENV)
    require(payload == expected, "isolated fixture permits only the fixed synthetic payload")
    # This fixture's logging policy is drop, not regex-redact. Do not attach a
    # child's untrusted output or exception text to the native queue log.
    child = subprocess.run(payload.argv, cwd=payload.cwd, env=payload.env, timeout=8,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=False)
    return child.returncode if child.returncode >= 0 else 128 - child.returncode


def synthetic_environment_fingerprint():
    # Test-only summary, never emitted or used for production authorization.
    return hashlib.sha256(b"\0".join(k + b"=" + v for k, v in sorted(os.environb.items()))).hexdigest()


def environment_control(root):
    # Compare exact child env against a direct spawn with the same env map
    # and interpreter. Darwin/Python may inject its own runtime variable.
    # Nothing from the submitter's environment is added to the test map.
    result = subprocess.run(
        [PYTHON, "-B", str(HERE), "--environment-control"],
        cwd=root / CWD, env=ENV, stdin=subprocess.DEVNULL, capture_output=True,
        check=True, timeout=8,
    )
    fingerprint = result.stdout.strip()
    require(len(fingerprint) == 64 and all(c in b"0123456789abcdef" for c in fingerprint),
            "invalid isolated environment reference")
    private_file(root / "fixture-env-reference", fingerprint)


def fixture_payload(args):
    cwd = Path.cwd()
    root = cwd.parent
    fixture_root(root)
    reference = read_private(root / "fixture-env-reference", 64)
    require(cwd.name == CWD and tuple(os.fsencode(v) for v in args) == ARGS
            and all(os.environb.get(k) == v for k, v in ENV.items())
            and synthetic_environment_fingerprint().encode("ascii") == reference
            and sys.stdin.read(1) == "", "synthetic payload input mismatch")
    with (root / "executions.txt").open("ab") as count:
        count.write(b"executed\n")
    sys.stdout.buffer.write(STDOUT)
    sys.stderr.buffer.write(STDERR)
    return 0


@contextmanager
def queue(client, daemon):
    with tempfile.TemporaryDirectory(prefix="pqenv-", dir="/tmp") as temp:
        root = Path(temp).resolve(strict=True)
        fixture_root(root)
        q = NativeQueue(root, client, daemon)

        def quiet_cli(*args, want=0):
            q.check_config()
            require(q.owns_endpoint(), "private endpoint is unavailable")
            result = q.run([q.client, "--config", str(q.config), "--color", "never", *args])
            require(result.returncode == want, "private Pueue command failed")
            return result.stdout

        # Deliberately suppress raw native output on fixture failures.
        q.cli = quiet_cli
        try:
            q.verify_versions()
            q.start()
            require(q.tasks() == {}, "disposable queue is not empty")
            yield q
        finally:
            q.cleanup()


def persisted(q, ident, kind):
    def read():
        try:
            raw = (q.root / "data/state.json").read_bytes()
        except FileNotFoundError:
            path = q.root / "data/state.json.gz"
            if not path.exists():
                return None
            raw = gzip.decompress(path.read_bytes())
        row = json.loads(raw)["tasks"].get(ident, {})
        if kind not in row.get("status", {}):
            return None
        return raw

    return wait_for(read, "native state was not persisted")


def raw_scenario(q):
    cwd = q.root / RAW_CWD
    cwd.mkdir()
    q.env["RAW_FIXTURE_VAR"] = RAW_ENV
    try:
        task = q.add("/usr/bin/true", RAW_ARG,
                     options=("--stashed", "--label", RAW_LABEL, "--working-directory", str(cwd)))
    finally:
        del q.env["RAW_FIXTURE_VAR"]
    row = q.status(task, "Stashed")
    data = persisted(q, task, "Stashed")
    require(RAW_ARG in row["command"] and RAW_ARG in row["original_command"]
            and row["label"] == RAW_LABEL and row["path"] == str(cwd)
            and all(x.encode() in data for x in (RAW_ARG, RAW_LABEL, RAW_CWD)),
            "raw synthetic comparison did not exercise command/label/path persistence")
    observed_env = RAW_ENV.encode() in data
    q.stop()
    print("Raw native persistence: argv/original_command/label/cwd=yes; "
          f"client env value={'yes' if observed_env else 'not observed'}.", flush=True)


def absent(raw):
    # Current fixture emits direct and serializable ASCII canaries only. A
    # whole-file scan of gzip-decoded native state/logs is stronger than UI
    # redaction, but is not proof for arbitrary third-party payload output.
    require(all(v not in raw and base64.b64encode(v) not in raw for v in DENIED),
            "synthetic payload data appeared in a persistent or diagnostic surface")


def scan(root):
    for folder in ("data", "state", "envelopes"):
        for path in (root / folder).rglob("*"):
            if path.is_file() and not path.is_symlink():
                raw = path.read_bytes()
                absent(gzip.decompress(raw) if raw.startswith(b"\x1f\x8b") else raw)
    for path in root.glob("daemon-*.log"):
        absent(path.read_bytes())


def protected_scenario(q):
    root = q.root
    for folder in ("vault", "envelopes", CWD):
        (root / folder).mkdir(mode=0o700)
    environment_control(root)
    queue_id = secrets.token_hex(16)
    key = AESGCM.generate_key(bit_length=256)
    private_file(root / "vault" / "test-key", key)

    def worker_authority():
        fresh = root / "worker-authority.tmp"
        private_file(fresh, json.dumps(
            {"queue": queue_id, "pid": q.child.pid, "client": q.client}).encode("ascii"))
        os.replace(fresh, root / "worker-authority.json")

    worker_authority()
    store = Store(root / "envelopes", key)
    payload = Payload(
        tuple(map(os.fsencode, [PYTHON, "-B", str(HERE), "--payload"])) + ARGS,
        os.fsencode(root / CWD), ENV,
    )
    cases = {}
    for case in ("exact", "wrong-binding", "missing", "tampered"):
        token = secrets.token_hex(16)
        task = q.add(*wire(token), options=("--stashed", "--label", GENERIC_LABEL))
        stashed = q.status(task, "Stashed")
        require(type(stashed["id"]) is int and str(stashed["id"]) == task
                and stashed["status"] == {"Stashed": {"enqueue_at": None}}
                and native_identity(stashed, root, token), "unexpected native stub identity")
        absent(persisted(q, task, "Stashed"))
        binding = Binding(queue_id, token, task, stashed["created_at"], config_digest(root))
        if case == "wrong-binding":
            store.seal(replace(binding, task_id=str(int(task) + 100)), payload)
        elif case != "missing":
            store.seal(binding, payload)
        if case == "tampered":
            record = root / "envelopes" / (token + ".sealed")
            raw = record.read_bytes()
            record.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        cases[case] = (task, binding)

    q.stop()
    scan(root)
    q.start()
    worker_authority()
    for task, binding in cases.values():
        require(q.status(task, "Stashed")["created_at"] == binding.created_at,
                "native restart changed task identity or launched a stash")
    require(not (root / "executions.txt").exists(), "stashed fixture ran before release")

    for case, (task, binding) in cases.items():
        q.cli("enqueue", task)
        done = q.status(task, "Done")
        result = "Success" if case == "exact" else {"Failed": 75}
        if done["status"]["Done"]["result"] != result:
            print("unexpected fixture result:", case, done["status"]["Done"]["result"],
                  file=sys.stderr)
        require(done["status"]["Done"]["result"] == result
                and done["created_at"] == binding.created_at, "unexpected native worker result")
        absent(persisted(q, task, "Done"))
        absent((root / "data" / "task_logs" / (task + ".log")).read_bytes())
    require((root / "executions.txt").read_bytes() == b"executed\n",
            "protected payload did not execute exactly once")
    absent(q.cli("status", "--json").encode())
    scan(root)

    # Native replay is attempted only inside this disposable test queue.
    exact, exact_binding = cases["exact"]
    q.stop()
    q.start()
    worker_authority()
    require(q.status(exact, "Done", "Success")["created_at"] == exact_binding.created_at,
            "terminal task identity changed after restart")
    q.cli("restart", "--in-place", "--stashed", exact)
    same = q.status(exact, "Stashed")
    require(same["created_at"] == exact_binding.created_at,
            "in-place restart changed identity; claim fence was not exercised")
    q.cli("enqueue", exact)
    q.status(exact, "Done", {"Failed": 75})
    require((root / "executions.txt").read_bytes() == b"executed\n",
            "consumed protected payload executed again")
    absent(persisted(q, exact, "Done"))
    q.stop()
    scan(root)
    print("Opaque native PASS: same task after restart; exact argv/env/cwd; "
          "stashed, missing, wrong, tampered and replay paths held; "
          "no canaries in native status or present saved state, backup and task/daemon logs.", flush=True)


def generic_payload(args,diagnostics=False):
    cwd=Path.cwd()
    root=cwd.parent
    fixture_root(root)
    require(cwd.name.startswith(CWD),"invalid generic fixture cwd")
    # Actual byte-exact argv/cwd/env is verified only against a private
    # synthetic reference; nothing from it is sent to the native queue.
    raw=b"\0".join([os.fsencode(cwd),*map(os.fsencode,args),
                   *(k+b"="+os.environb[k] for k in sorted(ENV))])
    reference=read_private(root/"fixture-generic-reference",64)
    require(hashlib.sha256(raw).hexdigest().encode()==reference and sys.stdin.read(1)==""
            and "FIXTURE_UNSET_CANARY" not in os.environ,
            "generic fixture exact input mismatch")
    if (root/"fixture-custody-native-wire").exists():
        import stat
        # Inspect only this payload's own descriptors. A lease FD is expected;
        # the broker stream must not survive exec into the payload.
        for name in os.listdir("/dev/fd"):
            if not name.isdecimal():continue
            try:st=os.fstat(int(name))
            except OSError:continue
            require(not stat.S_ISSOCK(st.st_mode),"custody socket inherited by payload")
    with (root/"executions.txt").open("ab") as count:
        count.write(b"executed\n")
    if diagnostics:
        from resource_payload_diagnostics import PREFIX
        import time
        for stream,canary,fill in ((sys.stdout,STDOUT,b"o"),(sys.stderr,STDERR,b"e")):
            stream.buffer.write(canary+b"\0\xff"+fill*(PREFIX-len(canary)-2))
            stream.buffer.flush()
        for _ in range(12):
            for stream,fill in ((sys.stdout,b"o"),(sys.stderr,b"e")):
                stream.buffer.write(fill*65536);stream.buffer.flush()
        with (root/"fixture-diagnostic-output-drained").open("x") as marker:marker.write("drained\n")
        deadline=time.monotonic()+30
        while (root/"fixture-diagnostic-wait").exists() and time.monotonic()<deadline:
            time.sleep(.05)
    else:
        sys.stdout.buffer.write(STDOUT)
        sys.stderr.buffer.write(STDERR)
    return 0


def fake_route(action,args):
    from resource_payload_fixture import (FIXTURE_REVIEW_PROMPT,FIXTURE_DEPLOY_SERVICE,
                                  FIXTURE_DEPLOY_PROJECT,FIXTURE_DEPLOY_REGION)
    import time
    cwd=Path.cwd();root=cwd.parent
    fixture_root(root)
    require(cwd.name.startswith(CWD),"invalid route fixture cwd")
    if action=="--fixture-codex":
        expected=["exec","--skip-git-repo-check","-m","example-readonly-model","-c",
                  'model_reasoning_effort="medium"',"-s","read-only","--json","--",FIXTURE_REVIEW_PROMPT]
        require(args==expected and all(os.environb.get(k)==v for k,v in ENV.items())
                and sys.stdin.read(1)=="","fake readonly command input mismatch")
        with (root/"fixture-codex-entered").open("x") as marker:marker.write("entered\n")
        deadline=time.monotonic()+8
        while not (root/"fixture-release-codex").exists() and time.monotonic()<deadline:
            time.sleep(.05)
        require((root/"fixture-release-codex").exists(),"readonly fixture release missing")
        code=0
    else:
        expected=["run","deploy",FIXTURE_DEPLOY_SERVICE,"--project",FIXTURE_DEPLOY_PROJECT,
                  "--region",FIXTURE_DEPLOY_REGION,"--source",".","--no-traffic",
                  "--update-secrets=FIXTURE_TOKEN=SEALED_SYNTHETIC_REFERENCE_CANARY:7"]
        require(args==expected and all(os.environ.get(k)==v for k,v in {
                "CLOUDSDK_CORE_DISABLE_PROMPTS":"1","CLOUDSDK_CORE_DISABLE_FILE_LOGGING":"true",
                "CLOUDSDK_CORE_LOG_HTTP":"false"}.items()) and "FIXTURE_INHERITED" not in os.environ
                and os.environ.get("HOME")==str(root/"home")
                and os.environ.get("PATH")==str(root/"fake-sdk")
                and sys.stdin.read(1)=="","fake reference SDK command input mismatch")
        code=19 if (root/"fixture-sdk-fail").exists() else 0
    with (root/"executions.txt").open("ab") as out:out.write(b"executed\n")
    sys.stdout.buffer.write(STDOUT);sys.stderr.buffer.write(STDERR)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    client, daemon = executable(args.pueue), executable(args.pueued)
    with queue(client, daemon) as q:
        raw_scenario(q)
    with queue(client, daemon) as q:
        protected_scenario(q)
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] in ("--worker", "--payload", "--environment-control", "--payload-generic", "--payload-diagnostics", "--fixture-codex", "--fixture-gcloud"):
        try:
            if sys.argv[1] == "--worker" and len(sys.argv) == 3:
                sys.exit(fixture_worker(sys.argv[2]))
            if sys.argv[1] == "--payload":
                sys.exit(fixture_payload(sys.argv[2:]))
            if sys.argv[1] in ("--payload-generic","--payload-diagnostics"):
                sys.exit(generic_payload(sys.argv[2:],diagnostics=sys.argv[1]=="--payload-diagnostics"))
            if sys.argv[1] in ("--fixture-codex","--fixture-gcloud"):
                sys.exit(fake_route(sys.argv[1],sys.argv[2:]))
            if sys.argv[1] == "--environment-control" and len(sys.argv) == 2:
                fixture_root(Path.cwd().parent)
                require(Path.cwd().name == CWD and all(os.environb.get(k) == v for k, v in ENV.items()),
                        "synthetic reference input mismatch")
                print(synthetic_environment_fingerprint())
                sys.exit(0)
        except (RuntimeError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as err:
            location = traceback.extract_tb(err.__traceback__)[-1]
            print(f"isolated payload unavailable; hold ({type(err).__name__}, "
                  f"{Path(location.filename).name}:{location.lineno})", file=sys.stderr)
            sys.exit(75)
        sys.exit(75)
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as err:
        # Allow fixed harness diagnostics, not native command output.
        where = ":".join(f"{Path(frame.filename).name}/{frame.lineno}"
                         for frame in traceback.extract_tb(err.__traceback__))
        print(f"isolated native PoC failed ({type(err).__name__}, {where})", file=sys.stderr)
        sys.exit(75)
