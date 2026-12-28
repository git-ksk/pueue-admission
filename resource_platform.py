"""macOS observations only; no admission, native queue, or signaling decisions."""
import math
import os
import re
import shutil
import subprocess

DEFAULT_DATA_VOLUME = "/System/Volumes/Data"
_SYSCTL = "/usr/sbin/sysctl"
_PS = "/bin/ps"
_PROCESS_COLUMNS = "pid=,ppid=,pgid=,state=,lstart="
_TELEMETRY_COLUMNS = "pid=,ppid=,pgid=,rss=,%cpu=,state=,lstart="
_SWAP_USED = re.compile(r"\bused\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGTP])(?=\s|$)")
_BOOT_SEC = re.compile(r"\bsec\s*=\s*([0-9]+)(?=[,}\s]|$)")


# Darwin ps uses locale-dependent strftime("%c"); Linux's default
# lstart uses the C-style layout. Validate complete observed layouts
# without forcing a locale or rewriting the saved identity text.
_DAY = r"(?:0?[1-9]|[12][0-9]|3[01])"
_MONTH = r"(?:0?[1-9]|1[0-2])"
_YEAR = r"[0-9]{4}"
_HOUR = r"(?:[01][0-9]|2[0-3])"
_MINUTE = r"[0-5][0-9]"
_SECOND = r"(?:[0-5][0-9]|60)"
_CLOCK = rf"{_HOUR}(?::{_MINUTE}[:.]|\.{_MINUTE}\.){_SECOND}"
# Localized names may contain combining marks and punctuation.
_WORD = r"[^\W\d_][^\d_\s:()/+\-]*"
_WORDS = rf"{_WORD}(?: +{_WORD})*"
_LSTART = re.compile(
    # Month-first or day-first, including Darwin's localized month names
    # and Japanese/Chinese numeric months (space-padded lstart days).
    rf"(?:"
    rf"{_WORD} +(?:{_WORDS} +{_DAY}|{_DAY} +{_WORDS}|{_MONTH}月?/ *{_DAY}) +{_CLOCK} +{_YEAR}"
    # Year before clock: day/month or month/day, plus fixed locale markers.
    rf"|(?:{_WORDS} +{_DAY}(?: +{_WORDS})?|{_DAY}\.? +{_WORDS}) +"
    rf"{_YEAR}(?:\. gads| (?:г|ж|ի)\.)? +{_CLOCK}"
    rf"|{_YEAR} - {_WORD} - +{_DAY} +{_WORD} +{_CLOCK}"
    rf"|{_YEAR} оны {_WORDS} сарын +{_DAY}, {_WORDS} гараг, +{_CLOCK}"
    rf"|{_YEAR}년 +{_MONTH}월 +{_DAY}일 +{_WORD} +{_HOUR}시 +{_MINUTE}분 +{_SECOND}초"
    rf"|{_DAY} +{_WORDS} +[0-9]{{2}}، ساعت +{_CLOCK} \([\w+\-:]+\)"
    rf")"
)


def _process_birth(value):
    # Unknown locale output is unavailable evidence, never an empty sample
    # or an invented birth time. The Darwin lstart buffer is bounded to 99.
    if len(value) > 99 or not value.isprintable() or not _LSTART.fullmatch(value):
        raise ProbeError("invalid process birth observation")
    return value


class ProbeError(ValueError):
    """The host observation is missing, incomplete or outside its contract."""


def parse_swap_mib(text):
    if type(text) is not str:
        raise ProbeError("unknown swap format")
    matches = _SWAP_USED.findall(text)
    if len(matches) != 1 or len(re.findall(r"\bused\s*=", text)) != 1:
        raise ProbeError("unknown swap format")
    number, unit = matches[0]
    value = float(number) * 1024 ** ("KMGTP".index(unit) - 1)
    if not math.isfinite(value):
        raise ProbeError("unknown swap format")
    return value


def parse_boot_time(text):
    if type(text) is not str:
        raise ProbeError("unknown boot time")
    matches = _BOOT_SEC.findall(text)
    if len(matches) != 1 or len(re.findall(r"\bsec\s*=", text)) != 1:
        raise ProbeError("unknown boot time")
    return _integer(matches[0], "unknown boot time", minimum=1)


def _integer(text, error, *, minimum=0):
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]+", text):
        raise ProbeError(error)
    try:
        value = int(text)
    except ValueError as exc:
        raise ProbeError(error) from exc
    if value < minimum:
        raise ProbeError(error)
    return value


def parse_process_rows(text, *, detailed=False, own_pid=None):
    """Preserve separate existing lease and telemetry tuple layouts."""
    if type(text) is not str:
        raise ProbeError("incomplete process snapshot")
    rows = {}
    for line in text.splitlines():
        fields = line.strip().split(maxsplit=6 if detailed else 4)
        if len(fields) != (7 if detailed else 5):
            raise ProbeError("incomplete process snapshot")
        pid, ppid, pgid = (_integer(x, "invalid process snapshot") for x in fields[:3])
        if pid in rows:
            raise ProbeError("duplicate process identity")
        if detailed:
            rss = _integer(fields[3], "invalid process snapshot")
            try:
                cpu = float(fields[4])
            except ValueError as exc:
                raise ProbeError("invalid process snapshot") from exc
            if not math.isfinite(cpu) or cpu < 0:
                raise ProbeError("invalid process snapshot")
            rows[pid] = (ppid, pgid, rss, cpu, fields[5], _process_birth(fields[6]))
        else:
            rows[pid] = (ppid, pgid, _process_birth(fields[4]), fields[3])
    if not rows or (own_pid is not None and own_pid not in rows):
        raise ProbeError("own process missing from snapshot" if own_pid is not None else "empty process snapshot")
    return rows


class MacOSPlatform:
    """Use native, bounded probes; dependency injection supports offline tests."""

    def __init__(self, disk_path=DEFAULT_DATA_VOLUME, *, check_output=None,
                 disk_usage=None, getloadavg=None, getpid=None):
        self.disk_path = disk_path
        self._check_output = check_output
        self._disk_usage = disk_usage
        self._getloadavg = getloadavg
        self._getpid = getpid

    def _output(self, *args, timeout):
        runner = subprocess.check_output if self._check_output is None else self._check_output
        output = runner(args, text=True, timeout=timeout)
        if type(output) is not str:
            raise ProbeError("invalid native probe response")
        return output

    def _sysctl(self, *keys, timeout):
        return self._output(_SYSCTL, "-n", *keys, timeout=timeout)

    def pressure(self, timeout=5):
        value = _integer(self._sysctl("kern.memorystatus_vm_pressure_level", timeout=timeout).strip(),
                         "unknown memory pressure")
        if value not in (1, 2, 4):
            raise ProbeError("unknown memory pressure")
        return value

    def disk_free_bytes(self):
        usage = shutil.disk_usage if self._disk_usage is None else self._disk_usage
        # An optional extra volume cannot substitute for protected Data
        # space (or turn an unreadable volume into known headroom).
        paths = (DEFAULT_DATA_VOLUME,) if os.fspath(self.disk_path) == DEFAULT_DATA_VOLUME else (DEFAULT_DATA_VOLUME, self.disk_path)
        values = [usage(path).free for path in paths]
        if any(type(value) is not int or value < 0 for value in values):
            raise ProbeError("invalid free disk observation")
        return min(values)

    def load_averages(self):
        getloadavg = os.getloadavg if self._getloadavg is None else self._getloadavg
        values = getloadavg()
        if (type(values) not in (tuple, list) or len(values) != 3
                or any(type(x) not in (float, int) or not math.isfinite(x) or x < 0 for x in values)):
            raise ProbeError("invalid load average observation")
        return tuple(values)

    def swap_mib(self, timeout=5):
        return parse_swap_mib(self._sysctl("vm.swapusage", timeout=timeout))

    def boot_time(self, timeout=3):
        return parse_boot_time(self._sysctl("kern.boottime", timeout=timeout))

    def memory_bytes(self, timeout=5):
        return _integer(self._sysctl("hw.memsize", timeout=timeout).strip(),
                        "invalid memory size observation", minimum=1)

    def free_memory_mib(self, timeout=8):
        fields = self._sysctl("hw.pagesize", "vm.page_free_count", timeout=timeout).split()
        if len(fields) != 2:
            raise ProbeError("invalid free memory observation")
        size = _integer(fields[0], "invalid free memory observation", minimum=1)
        pages = _integer(fields[1], "invalid free memory observation")
        return size * pages / 2**20

    def process_rows_without_probe(self, *, timeout=5):
        """Exclude only this exact successfully reaped native ps child.

        A ps snapshot can include the observer subprocess itself. Its
        Popen PID and direct parent establish which row may be removed.
        Every other row remains visible to the caller.
        """
        own = os.getpid()
        with subprocess.Popen((_PS, "-axo", _PROCESS_COLUMNS), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True) as probe:
            try:
                output, _ = probe.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                probe.kill()
                probe.communicate()
                raise
            if probe.returncode != 0:
                raise ProbeError("process probe did not complete")
            rows = parse_process_rows(output, own_pid=own)
            if probe.pid in rows:
                if rows[probe.pid][0] != own or probe.pid == own:
                    raise ProbeError("process probe identity mismatch")
                del rows[probe.pid]
        return rows

    def process_rows(self, *, detailed=False, timeout=5):
        getpid = os.getpid if self._getpid is None else self._getpid
        columns = _TELEMETRY_COLUMNS if detailed else _PROCESS_COLUMNS
        return parse_process_rows(self._output(_PS, "-axo", columns, timeout=timeout),
                                  detailed=detailed, own_pid=getpid())
