"""Presence-only operator markers for the cooperative admission policy."""

import contextlib
import os
import pathlib
import stat

import resource_runtime as rt


def _directory_identity(info):
    return info.st_dev, info.st_ino, info.st_uid, info.st_mode


def _file_identity(info):
    return (_directory_identity(info), info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _check_file(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
        raise rt.Deferred('unsafe policy marker; inspect before changing policy')


@contextlib.contextmanager
def _state_directory(path):
    try:
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISDIR(before.st_mode) or before.st_uid != os.getuid()
                    or before.st_mode & 0o022):
                raise rt.Deferred('unsafe policy marker directory; inspect before changing policy')
            yield fd, before
        finally:
            os.close(fd)
    except OSError as exc:
        raise rt.Deferred('policy marker unavailable; inspect before changing policy') from exc


def _check_directory(path, before):
    if _directory_identity(path.parent.lstat()) != _directory_identity(before):
        raise rt.Deferred('policy marker directory changed; inspect before retry')


def _present(path, directory, directory_info, *, sync=False):
    try:
        before = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        _check_directory(path, directory_info)
        return False
    _check_file(before)
    fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        opened = os.fstat(fd)
        _check_file(opened)
        if _file_identity(before) != _file_identity(opened):
            raise rt.Deferred('policy marker changed; inspect before retry')
        if sync:
            # A retry following a failed flush may see an already-created file.
            # Make the existing file and directory durable without rewriting it.
            os.fsync(fd)
            os.fsync(directory)
        after = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        _check_file(after)
        if _file_identity(opened) != _file_identity(after):
            raise rt.Deferred('policy marker changed; inspect before retry')
        _check_directory(path, directory_info)
        return True
    finally:
        os.close(fd)


def present(path):
    """True for a stable private file; only a clean absence is False.

    Marker data is never read: existing operator files authorize only by
    presence. The caller rechecks under the start gate before any policy action.
    """
    path = pathlib.Path(path)
    with _state_directory(path) as (directory, directory_info):
        return _present(path, directory, directory_info)


def ensure_frozen(path, contents):
    """Create a missing freeze marker under the gate; never repair an old entry."""
    path = pathlib.Path(path)
    with _state_directory(path) as (directory, directory_info):
        if not _present(path, directory, directory_info):
            fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                stream.write(contents)
        if not _present(path, directory, directory_info, sync=True):
            raise rt.Deferred('policy marker disappeared; inspect before retry')
