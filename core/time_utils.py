"""Unified Beijing Time (UTC+8, YYYY-MM-DD HH:MM:SS) helpers using Python stdlib only."""
import datetime as dt
import re
import time

BEIJING_TZ = dt.timezone(dt.timedelta(hours=8), name='UTC+8')
STANDARD_FMT = '%Y-%m-%d %H:%M:%S'
_ISO_TS_RE = re.compile(r'\b(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?\b')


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
