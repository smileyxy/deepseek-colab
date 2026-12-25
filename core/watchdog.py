"""Multi-layer watchdog helpers: activity fusion, orphan session detection, and heartbeat gating."""
import json
import re
import time


_KNOWN_ACCELS = {'G4', 'H100', 'A100', 'L4', 'V100', 'T4', 'TPU', 'V2-8', 'V5E-1', 'V6E-1', 'CPU'}


def parse_colab_sessions_output(out_text):
    """Parse `colab sessions` output into structured session dicts.

    Supports both modern colab-cli output:
      `[?] gpu-g4-s-use5a0-abc123 | Hardware: G4 | Shape: Standard | Variant: GPU`
    and compact/legacy lines:
      `[?] T4`, `[old-job] A100`.
    """
    sessions = []
    for line in (out_text or '').splitlines():
        s = line.strip()
        if not s:
            continue
        m = re.search(r'\[([^\]]+)\]', s)
        if not m:
            continue
        name = m.group(1).strip()
        if name.lower() in ('info', 'warn', 'error', 'colab'):
            continue
        rest = s[m.end():].strip()
        parts = [p.strip() for p in rest.split('|') if p.strip()]
        endpoint = ''
        accelerator = ''
        shape = ''
        variant = ''
        for idx, part in enumerate(parts):
            if ':' in part:
                k, _, v = part.partition(':')
                kl = k.strip().lower()
                val = v.strip()
                if kl in ('hardware', 'accelerator', 'gpu'):
                    up = val.upper()
                    if up not in ('', 'NONE', '-', 'N/A', 'UNKNOWN'):
                        accelerator = up
                elif kl == 'shape':
                    shape = val
                elif kl == 'variant':
                    variant = val
                elif kl == 'endpoint':
                    endpoint = val
            elif idx == 0:
                tok = part.split()[0].strip()
                tok_up = tok.upper()
                if tok_up in _KNOWN_ACCELS:
                    accelerator = tok_up
                elif '-' in tok and len(tok) >= 6:
                    endpoint = tok
                elif not accelerator and tok:
                    accelerator = tok_up
        if not accelerator and endpoint:
            em = re.match(r'^gpu-([a-z0-9]+)-', endpoint, re.IGNORECASE)
            if em:
                accelerator = em.group(1).upper()
            elif endpoint.lower().startswith('tpu-'):
                accelerator = 'TPU'
            elif endpoint.lower().startswith('m-s-'):
                accelerator = 'CPU'
        if not accelerator and variant.upper() in ('DEFAULT', 'CPU'):
            accelerator = 'CPU'

        hw_label = accelerator or '未知硬件'
        adoptable = (accelerator == 'G4')
        if name == '?':
            display = ('%s (%s)' % (hw_label, endpoint)) if endpoint else hw_label
        else:
            if endpoint:
                display = '%s · %s (%s)' % (name, hw_label, endpoint)
            elif hw_label != '未知硬件':
                display = '%s (%s)' % (name, hw_label)
            else:
                display = name

        sessions.append({
            'name': name,
            'endpoint': endpoint,
            'accelerator': accelerator,
            'shape': shape,
            'variant': variant,
            'adoptable': adoptable,
            'display': display,
            'raw': s,
            'orphan': name == '?',
        })
    return sessions


def find_orphan_sessions(sessions_output, managed_session_name):
    """Return active Colab sessions that do not match the managed session name."""
    found = parse_colab_sessions_output(sessions_output)
    return [item for item in found if item['name'] != managed_session_name]


def find_adoptable_g4(orphans):
    """Return the first unmanaged active G4 session dict, or None."""
    for item in (orphans or []):
        if isinstance(item, dict) and (item.get('adoptable') or str(item.get('accelerator') or '').upper() == 'G4'):
            return item
    return None


_PROBE_ERROR_MARKERS = (
    'traceback', 'exception', 'connectionerror', 'readtimeout', 'timed out',
    'timeout', 'http 5', 'http 429', '503', '502', '504', 'unauthorized',
    'refresherror', 'failed to', 'cannot connect', 'dns', 'ssl', 'winerror',
)


def classify_colab_session_probe(rc, out_text, session_name):
    """Classify `colab sessions` result strictly into 'alive' | 'gone' | 'unknown'.

    Prevents transient network / CLI errors from being misread as 'session gone' and
    causing accidental termination of a healthy cloud GPU.
    """
    txt = str(out_text or '')
    low = txt.lower()
    if int(rc) != 0:
        return 'unknown'
    if ('[%s]' % session_name) in txt:
        return 'alive'
    if any(tok in low for tok in _PROBE_ERROR_MARKERS):
        return 'unknown'
    if 'no active sessions' in low or 'active sessions' in low or '[' in txt:
        return 'gone'
    return 'unknown'


def parse_vm_activity(raw_text):
    """Extract activity.json dict printed by vmx('cat /content/res/activity.json')."""
    if not raw_text:
        return {}
    start = raw_text.find('{')
    end = raw_text.rfind('}')
    if start < 0 or end <= start:
        return {}
    try:
        obj = json.loads(raw_text[start:end + 1])
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def effective_idle_seconds(now, local_last_activity, vm_activity=None):
    """Merge local gateway activity and VM-direct tunnel activity timestamps."""
    latest = float(local_last_activity or 0.0)
    if vm_activity and vm_activity.get('last_active_ts'):
        latest = max(latest, float(vm_activity['last_active_ts']))
    if latest <= 0:
        return 0.0
    return max(0.0, float(now) - latest)


def should_send_host_heartbeat(now, last_heartbeat_ts, idle_s, idle_min, interval_s=600.0):
    """Send kernel/VM heartbeat inside the active window, or continuously when idle stop is disabled (idle_min <= 0)."""
    if float(idle_min) > 0 and idle_s >= float(idle_min) * 60.0:
        return False
    return (float(now) - float(last_heartbeat_ts or 0.0)) >= float(interval_s)
