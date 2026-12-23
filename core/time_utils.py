"""Unified Beijing Time (UTC+8, YYYY-MM-DD HH:MM:SS) helpers using Python stdlib only."""
import datetime as dt
import os
import re
import time

BEIJING_TZ = dt.timezone(dt.timedelta(hours=8), name='UTC+8')
STANDARD_FMT = '%Y-%m-%d %H:%M:%S'
_ISO_TS_RE = re.compile(r'\b(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?\b')
_LINE_TS_RE = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\b')


def now_beijing_naive():
    """Return current Beijing wall-clock time as a naive datetime (consistent across UTC/UTC+8 hosts)."""
    return dt.datetime.now(BEIJING_TZ).replace(tzinfo=None)


def format_beijing(ts=None, fmt=STANDARD_FMT):
    """Format epoch seconds (default: now) as Beijing Time string."""
    val = time.time() if ts is None else float(ts)
    return dt.datetime.fromtimestamp(val, tz=BEIJING_TZ).strftime(fmt)


def normalize_beijing_text(text):
    """Normalize ISO-8601 timestamps inside text/logs to standard Beijing Time `YYYY-MM-DD HH:MM:SS`."""
    if not text:
        return text

    def _repl(m):
        date_p, time_p, tz_p = m.group(1), m.group(2), m.group(3)
        if tz_p:
            iso = '%sT%s%s' % (date_p, time_p, '+00:00' if tz_p == 'Z' else tz_p)
            if len(tz_p) == 5 and (tz_p.startswith('+') or tz_p.startswith('-')) and ':' not in tz_p:
                iso = '%sT%s%s:%s' % (date_p, time_p, tz_p[:3], tz_p[3:])
            try:
                return dt.datetime.fromisoformat(iso).astimezone(BEIJING_TZ).strftime(STANDARD_FMT)
            except ValueError:
                pass
        return '%s %s' % (date_p, time_p)

    return _ISO_TS_RE.sub(_repl, str(text))


def parse_beijing_line_ts(line):
    """Parse a leading Beijing/ISO timestamp from a log line into a naive Beijing datetime."""
    if not line:
        return None
    head = normalize_beijing_text(str(line)[:36].lstrip())
    m = _LINE_TS_RE.match(head)
    if not m:
        return None
    try:
        return dt.datetime.strptime(m.group(1), STANDARD_FMT)
    except ValueError:
        return None


def prune_log_file(path, retention_days=7, now_dt=None):
    """Prune lines older than `retention_days` (Beijing Time) from `path` and clean stale `.1` backup.

    Returns the number of pruned lines from `path` (plus 1 if a stale `.1` rotation file was removed).
    """
    days = max(1, int(retention_days or 7))
    now_dt = now_dt or now_beijing_naive()
    cutoff = now_dt - dt.timedelta(days=days)
    removed = 0

    rot = path + '.1'
    if os.path.isfile(rot):
        try:
            rot_mtime = dt.datetime.fromtimestamp(os.path.getmtime(rot), tz=BEIJING_TZ).replace(tzinfo=None)
            if rot_mtime < cutoff:
                os.remove(rot)
                removed += 1
        except OSError:
            pass

    if not os.path.isfile(path):
        return removed
    try:
        mtime_dt = dt.datetime.fromtimestamp(os.path.getmtime(path), tz=BEIJING_TZ).replace(tzinfo=None)
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            lines = f.readlines()
    except OSError:
        return removed

    kept = []
    keep_cur = mtime_dt >= cutoff
    pruned_lines = 0
    for line in lines:
        ts = parse_beijing_line_ts(line)
        if ts is not None:
            keep_cur = ts >= cutoff
        if keep_cur:
            kept.append(line)
        else:
            pruned_lines += 1

    if pruned_lines > 0:
        tmp = '%s.%d.prune.tmp' % (path, os.getpid())
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
            fd = os.open(tmp, flags, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(''.join(kept).encode('utf-8'))
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, path)
            removed += pruned_lines
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass
    return removed
