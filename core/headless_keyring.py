"""Headless file-backed keyring adapter for Linux/Docker + OAuth2 credential export/import.

Allows google-colab-cli to persist OAuth2 refresh tokens cleanly inside a 0600 JSON file
(/data/state/colab_keyring.json) when no OS desktop keyring or D-Bus session is available.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys

try:
    from keyring.backend import KeyringBackend  # type: ignore
except ImportError:
    class KeyringBackend:  # pragma: no cover - fallback when keyring is absent
        priority = 1


def _default_keyring_path():
    state = os.environ.get('LLM_STATE') or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'state')
    return os.environ.get('LLM_KEYRING_FILE') or os.path.join(state, 'colab_keyring.json')


def _xor_stream(data, key, nonce):
    out = bytearray(len(data))
    pos = 0
    blk = 0
    while pos < len(data):
        pad = hashlib.sha256(key + nonce + blk.to_bytes(4, 'big')).digest()
        take = min(len(pad), len(data) - pos)
        for i in range(take):
            out[pos + i] = data[pos + i] ^ pad[i]
        pos += take
        blk += 1
    return bytes(out)


def _encrypt_payload(raw_bytes, passphrase):
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac('sha256', passphrase.encode('utf-8'), salt, 120000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    ct = _xor_stream(raw_bytes, enc_key, nonce)
    tag = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    return {
        'v': 1,
        'encrypted': True,
        'salt': base64.b64encode(salt).decode('ascii'),
        'nonce': base64.b64encode(nonce).decode('ascii'),
        'ct': base64.b64encode(ct).decode('ascii'),
        'tag': base64.b64encode(tag).decode('ascii'),
    }


def _decrypt_payload(obj, passphrase):
    salt = base64.b64decode(obj['salt'])
    nonce = base64.b64decode(obj['nonce'])
    ct = base64.b64decode(obj['ct'])
    tag = base64.b64decode(obj['tag'])
    dk = hashlib.pbkdf2_hmac('sha256', passphrase.encode('utf-8'), salt, 120000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    expect = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise ValueError('invalid passphrase or corrupted keyring bundle')
    return _xor_stream(ct, enc_key, nonce)


def _write_private_json(path, obj):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = '%s.%d.tmp' % (path, os.getpid())
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
    fd = os.open(tmp, flags, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(json.dumps(obj, indent=2).encode('utf-8'))
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


class FileKeyring(KeyringBackend):
    """0600 file-backed keyring compatible with python-keyring / google-colab-cli."""
    priority = 10

    def __init__(self, path=None):
        self._path = path or _default_keyring_path()

    @property
    def path(self):
        return self._path or _default_keyring_path()

    def _load(self):
        p = self.path
        if not os.path.exists(p):
            return {}
        try:
            with open(p, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get('encrypted'):
                pw = os.environ.get('LLM_KEYRING_PASSPHRASE', '')
                if not pw:
                    return {}
                raw = _decrypt_payload(data, pw)
                return json.loads(raw.decode('utf-8'))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, data):
        pw = os.environ.get('LLM_KEYRING_PASSPHRASE', '')
        payload = _encrypt_payload(json.dumps(data).encode('utf-8'), pw) if pw else data
        _write_private_json(self.path, payload)

    def get_password(self, service, username):
        return self._load().get('%s\x00%s' % (service, username))

    def set_password(self, service, username, password):
        data = self._load()
        data['%s\x00%s' % (service, username)] = password
        self._save(data)

    def delete_password(self, service, username):
        data = self._load()
        key = '%s\x00%s' % (service, username)
        if key not in data:
            raise KeyError('password not found')
        del data[key]
        self._save(data)


def export_colab_auth(out_path, service_hints=('google-colab-cli', 'colab-cli'), passphrase=None, store_data=None):
    """Export colab-cli OAuth2 keyring entries and settings.json into a portable 0600 bundle."""
    entries = {}
    if store_data is not None:
        entries = dict(store_data)
    else:
        # Try local file keyring first, then OS keyring
        fk = FileKeyring()
        for k, v in fk._load().items():
            entries[k] = v
        if not entries:
            try:
                import keyring  # type: ignore
                cfg_dir = os.path.join(os.path.expanduser('~'), '.config', 'colab-cli')
                for svc in service_hints:
                    for user in ('oauth2', 'default', 'token', 'credentials'):
                        val = keyring.get_password(svc, user)
                        if val:
                            entries['%s\x00%s' % (svc, user)] = val
                settings_p = os.path.join(cfg_dir, 'settings.json')
                if os.path.exists(settings_p):
                    entries['__settings_json__'] = open(settings_p, 'r', encoding='utf-8').read()
            except Exception:
                pass
    bundle = {'format': 'deepseek-colab-auth-v1', 'entries': entries}
    raw = json.dumps(bundle).encode('utf-8')
    payload = _encrypt_payload(raw, passphrase) if passphrase else bundle
    _write_private_json(out_path, payload)
    return len(entries)


def import_colab_auth(in_path, target_keyring_path=None, passphrase=None, write_os_keyring=False):
    """Import an exported bundle into the headless file keyring (and optionally OS keyring)."""
    with open(in_path, 'r', encoding='utf-8') as f:
        obj = json.load(f)
    if obj.get('encrypted'):
        pw = passphrase or os.environ.get('LLM_KEYRING_PASSPHRASE', '')
        if not pw:
            raise ValueError('encrypted auth bundle requires passphrase (LLM_KEYRING_PASSPHRASE)')
        obj = json.loads(_decrypt_payload(obj, pw).decode('utf-8'))
    if obj.get('format') != 'deepseek-colab-auth-v1' or not isinstance(obj.get('entries'), dict):
        raise ValueError('invalid auth bundle format')

    entries = dict(obj['entries'])
    settings_raw = entries.pop('__settings_json__', None)
    fk = FileKeyring(path=target_keyring_path)
    merged = fk._load()
    merged.update(entries)
    fk._save(merged)

    if write_os_keyring:
        try:
            import keyring  # type: ignore
            for k, v in entries.items():
                if '\x00' in k:
                    svc, user = k.split('\x00', 1)
                    keyring.set_password(svc, user, v)
        except Exception:
            pass

    if settings_raw:
        cfg_dir = os.path.join(os.path.expanduser('~'), '.config', 'colab-cli')
        os.makedirs(cfg_dir, exist_ok=True)
        sp = os.path.join(cfg_dir, 'settings.json')
        with open(sp, 'w', encoding='utf-8', newline='\n') as f:
            f.write(settings_raw)
    return len(entries)


def enable_headless_keyring_env(env=None):
    """Ensure headless Linux containers route keyring calls to FileKeyring."""
    target = env if env is not None else os.environ
    if os.name != 'nt' and not target.get('PYTHON_KEYRING_BACKEND') and not target.get('DBUS_SESSION_BUS_ADDRESS'):
        target['PYTHON_KEYRING_BACKEND'] = 'core.headless_keyring.FileKeyring'
    return target


if __name__ == '__main__':  # pragma: no cover
    if len(sys.argv) >= 3 and sys.argv[1] == 'export':
        n = export_colab_auth(sys.argv[2], passphrase=os.environ.get('LLM_KEYRING_PASSPHRASE') or None)
        print('exported %d entries to %s' % (n, sys.argv[2]))
    elif len(sys.argv) >= 3 and sys.argv[1] == 'import':
        n = import_colab_auth(sys.argv[2], passphrase=os.environ.get('LLM_KEYRING_PASSPHRASE') or None)
        print('imported %d entries from %s' % (n, sys.argv[2]))
    else:
        sys.exit('usage: headless_keyring.py export|import FILE')
