"""Opt-in, reference-only secret bindings for a managed Cloud Run deploy."""
import hashlib
import json
import os
import pathlib
import re
import stat

ROOT = pathlib.Path.home() / '.local/state/resource-cloud-run-refs'
MAX_BYTES = 16 * 1024
MAX_BINDINGS = 32
DIGEST = re.compile(r'[0-9a-f]{64}')
KEY_SHAPED = re.compile(r'(?i)sk-[a-z0-9_-]{12,}')
CREDENTIAL = re.compile(r'(?i)(?:--?(?:api[-_]?key|access[-_]?token|token|password|secret|authorization)(?:=|$)|(?:api[-_]?key|access[-_]?token|token|password|secret|authorization)\s*[:=]|https?://[^/\s]+:[^/\s]+@|\bBearer\s+\S+|\bsk-[A-Za-z0-9_-]{12,})')
VALUE_OPTIONS = {'--project', '--region', '--source', '--image'}
SWITCH_OPTIONS = {'--no-traffic'}
# Per-invocation Cloud SDK properties; do not change the user's configuration.
SDK_ENV = {
    'CLOUDSDK_CORE_DISABLE_PROMPTS': '1',
    'CLOUDSDK_CORE_DISABLE_FILE_LOGGING': 'true',
    'CLOUDSDK_CORE_LOG_HTTP': 'false',
}


def check_command(cmd):
    """Only the direct command and options with no embedded config/credential input."""
    if cmd[:3] != ['gcloud', 'run', 'deploy'] or len(cmd) < 4 or not re.fullmatch(r'[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?', cmd[3]):
        raise ValueError('reference bindings require direct gcloud run deploy SERVICE')
    seen = {}
    i = 4
    while i < len(cmd):
        name, separator, value = cmd[i].partition('=')
        if name in seen:
            raise ValueError('duplicate Cloud Run deploy option')
        seen[name] = None
        if name in VALUE_OPTIONS:
            if not separator:
                i += 1
                value = cmd[i] if i < len(cmd) else ''
            if not re.fullmatch(r'[A-Za-z0-9_./:@-]+', value) or value.startswith('-'):
                raise ValueError('invalid Cloud Run deploy option value')
            seen[name] = value
        elif name not in SWITCH_OPTIONS or separator:
            raise ValueError('unsupported Cloud Run deploy option with reference bindings')
        i += 1
    if len(seen.keys() & {'--image', '--source'}) != 1:
        raise ValueError('reference bindings require exactly one of --source or --image')
    if '--source' in seen and seen['--source'] != '.':
        raise ValueError('reference bindings support only the current directory as deploy source')
    project, region = seen.get('--project', ''), seen.get('--region', '')
    if not all(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,61}', x) for x in (project, region)):
        raise ValueError('reference bindings require an explicit project and region')
    return '.'.join((project, region, cmd[3], 'json'))


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError
        obj[key] = value
    return obj


def read_bindings(filename, cwd, *, protected=False):
    """Exact typed references; legacy source raw fixture compatibility only."""
    if type(protected) is not bool:raise ValueError('invalid Cloud Run reference mode')
    try:
        root = ROOT.resolve(strict=True)
        if root.is_relative_to(cwd.resolve(strict=True)):
            raise ValueError
        # Use a relative no-follow open anchored to the verified directory.
        dirfd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            parent = os.fstat(dirfd)
            if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700:
                raise ValueError
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
        finally:
            os.close(dirfd)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1
                    or stat.S_IMODE(st.st_mode) not in (0o400, 0o600) or st.st_size > MAX_BYTES):
                raise ValueError
            with os.fdopen(fd, 'rb', closefd=False) as f:
                raw = f.read(MAX_BYTES + 1)
        finally:
            os.close(fd)
        if len(raw) > MAX_BYTES:
            raise ValueError
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object)
        if type(doc) is not dict or doc.keys() != {'env'} or type(doc['env']) is not list or not 1 <= len(doc['env']) <= MAX_BINDINGS:
            raise ValueError
        refs = {}
        for item in doc['env']:
            if type(item) is not dict or item.keys() != {'name', 'secret', 'version'} or any(type(v) is not str for v in item.values()):
                raise ValueError
            name, secret, version = item['name'], item['secret'], item['version']
            if (not re.fullmatch(r'[A-Z_][A-Z0-9_]{0,127}', name) or name in refs
                    or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,254}', secret)
                    or (not protected and KEY_SHAPED.fullmatch(secret))
                    or not re.fullmatch(r'latest|[1-9][0-9]{0,18}', version)):
                raise ValueError
            refs[name] = secret + ':' + version
    except (OSError, ValueError, RecursionError):
        raise ValueError('Cloud Run reference manifest is missing or invalid (requires owner-only regular file and typed references)') from None
    return hashlib.sha256(raw).hexdigest(), '--update-secrets=' + ','.join(name + '=' + refs[name] for name in sorted(refs))
