"""Isolated offline regression & fault-injection tests for the 6 P1 collaborative audit findings.

All tests run strictly offline in temporary directories with isolated STATE/SESSION/LOG/HOME/USERPROFILE,
never touching production state, real Colab accounts/billing APIs, live 18080 instances, or real GPUs.
"""
import asyncio
import contextlib
import hashlib
import http.client
import http.server
import io
import json
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import llm
from core import allocator as g4_allocator
from core import auth as auth_mod
from core import ledger as ledger_mod
from vm import gate as vm_gate
from vm import jobs as vm_jobs

_MOD_TMP = None
_ORIG_LLM_PATHS = None


def setUpModule():
    global _MOD_TMP, _ORIG_LLM_PATHS
    _MOD_TMP = tempfile.TemporaryDirectory()
    _ORIG_LLM_PATHS = (llm.STATE, llm.SESSION, llm.LOG, list(llm.ECHO))
    llm.STATE = _MOD_TMP.name
    llm.SESSION = os.path.join(_MOD_TMP.name, 'session.json')
    llm.LOG = os.path.join(_MOD_TMP.name, 'llm.log')
    llm.ECHO[0] = False


def tearDownModule():
    global _MOD_TMP, _ORIG_LLM_PATHS
    time.sleep(0.05)
    if _ORIG_LLM_PATHS is not None:
        llm.STATE, llm.SESSION, llm.LOG = _ORIG_LLM_PATHS[:3]
        llm.ECHO[0] = _ORIG_LLM_PATHS[3][0]
        _ORIG_LLM_PATHS = None
    if _MOD_TMP is not None:
        _MOD_TMP.cleanup()
        _MOD_TMP = None


def _free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _file_contains(path, needle):
    if not os.path.isfile(path):
        return False
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return needle in f.read()
    except OSError:
        return False


def _wait_until(pred, timeout=3.0, step=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(step)
    return bool(pred())


# ==============================================================================
# P1-1: Cloud state 3-state authority & stop/unassign safety
# ==============================================================================
class TestP1CloudStateAndStopSafety(unittest.TestCase):
    def test_stop_cloud_unknown_probe_preserves_state_ledger_and_nbh(self):
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            nbh_path = os.path.join(td, 'allocator_nbh.json')
            sess = {
                'name': 'llm-ds41',
                't0': time.time() - 600,
                'stages': {'allocated': 12.0},
                'endpoint': 'r-test-ep-1',
                'runtime_name': 'runtimes/r-test-ep-1',
                'balance_start': 500.0,
            }
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump(sess, f)
            with open(nbh_path, 'w', encoding='utf-8') as f:
                json.dump({'nbh': '11111111-1111-1111-1111-111111111111', 'runtime_id': 'runtimes/r-test-ep-1'}, f)

            fake_tunnel = type('_T', (), {'status': lambda self: {'mode': 'gateway', 'running': False}})()
            iso_ledger = ledger_mod.BillingLedger(td)
            stop_calls = []

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'probe_session_state', return_value='unknown'), \
                    mock.patch.object(llm, 'usage', return_value=(None, None)), \
                    mock.patch.object(llm, 'vmx', return_value=(1, 'network error')), \
                    mock.patch.object(llm, 'kill_rec'), \
                    mock.patch.object(llm, 'get_tunnel', return_value=fake_tunnel), \
                    mock.patch.object(llm, 'get_ledger', return_value=iso_ledger), \
                    mock.patch.object(llm, '_public_api_colab_py', return_value='fake-py'), \
                    mock.patch.object(g4_allocator, 'run_stop_session_subprocess', side_effect=lambda *a, **kw: (stop_calls.append((a, kw)), False)[1]), \
                    mock.patch.object(llm, 'colab', return_value=(1, 'network error')), \
                    mock.patch.object(llm.time, 'sleep'):
                still = llm.stop_cloud(dict(sess), 'manual down')

            self.assertTrue(still, 'unknown cloud probe MUST be treated as unconfirmed/still active (never gone)')
            self.assertTrue(os.path.isfile(sess_path), 'session.json MUST NOT be deleted when cloud state is unknown')
            with open(sess_path, 'r', encoding='utf-8') as f:
                saved = json.load(f)
            self.assertTrue(saved.get('stopping'))
            self.assertEqual(saved.get('stop_state'), 'unknown')
            self.assertEqual(len(iso_ledger.list_sessions()), 0, 'MUST NOT settle billing ledger on unknown state')
            self.assertTrue(os.path.isfile(nbh_path), 'MUST NOT clear allocator_nbh.json when stop state is unknown')

    def test_manager_stop_still_active_does_not_emit_released_notification_or_allow_rerent(self):
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            sess = {
                'name': 'llm-ds41',
                't0': time.time() - 300,
                'stages': {'allocated': 5.0},
                'endpoint': 'r-still-alive',
                'runtime_name': 'runtimes/r-still-alive',
                'stopping': True,
                'stop_state': 'alive',
            }
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump(sess, f)

            mgr = llm.Manager()
            mgr.state = 'stopping'
            notifs = []
            mgr.on_notify = lambda k, t, m: notifs.append((k, t, m))

            def fake_stop_cloud(*args, **kwargs):
                llm._cache['stopped'] = (1.23, 300.0)
                llm._cache['stop_state'] = 'alive'
                with open(sess_path, 'w', encoding='utf-8') as fh:
                    json.dump(sess, fh)
                return True

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'stop_cloud', side_effect=fake_stop_cloud):
                mgr._stop('manual down')

            _wait_until(lambda: len(notifs) >= 1, timeout=1.0)
            titles = [t for _, t, _ in notifs]
            self.assertFalse(any('已退租释放' in t for t in titles), 'MUST NOT emit released notification when still active: %r' % (notifs,))
            self.assertTrue(mgr.last_stop.get('still_active'))
            # Refusing blind re-rent when unconfirmed stopping session.json exists
            with mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'probe_session_state', return_value='unknown'), \
                    mock.patch.object(llm, 'cleanup_local') as mock_clean:
                with self.assertRaises(llm.StartError):
                    mgr._start(new=True)
                mock_clean.assert_not_called()

    def test_start_and_watchdog_do_not_conflate_unknown_with_gone(self):
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            sess = {
                'name': 'llm-ds41',
                't0': time.time() - 30 * 3600,
                'stages': {'allocated': 8.0},
                'endpoint': 'r-keep-me',
                'runtime_name': 'runtimes/r-keep-me',
            }
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump(sess, f)

            mgr = llm.Manager()
            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'probe_session_state', return_value='unknown'):
                # _start(new=False) MUST preserve session.json on unknown
                res = mgr._start(new=False)
                self.assertFalse(res)
                self.assertTrue(os.path.isfile(sess_path), '_start(new=False) must not delete session.json when probe is unknown')

            # watchdog() MUST NOT break on attempt 1 and log "stopped" when probe returns unknown
            stop_tries = []
            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'probe_session_state', return_value='unknown'), \
                    mock.patch.object(llm, '_public_api_colab_py', return_value='fake-py'), \
                    mock.patch.object(g4_allocator, 'run_stop_session_subprocess', side_effect=lambda *a, **kw: (stop_tries.append(a), False)[1]), \
                    mock.patch.object(llm, 'colab', return_value=(1, 'err')), \
                    mock.patch.object(llm, 'kill_rec'), \
                    mock.patch.object(llm.time, 'sleep'):
                llm.watchdog('llm-ds41', sess['t0'], sess['t0'] + 1.0)

            self.assertGreaterEqual(len(stop_tries), 3, 'watchdog must retry stop across unknown probes, got %d' % len(stop_tries))
            with open(log_path, 'r', encoding='utf-8') as f:
                log_txt = f.read()
            self.assertNotIn('session stopped', log_txt, 'watchdog must not log session stopped on unknown probe')


# ==============================================================================
# P1-2: Public API helper store OSError, typer.Exit, vmx rc, session epoch
# ==============================================================================
class TestP1PublicApiHeartbeatAndEpoch(unittest.TestCase):
    def _write_fake_colab_pkg(self, td, store_add_raises=False, store_seed=None, exec_behavior='ok', get_runtime_log=None):
        pkg = os.path.join(td, 'colab_cli')
        cmds = os.path.join(pkg, 'commands')
        os.makedirs(cmds, exist_ok=True)
        with open(os.path.join(pkg, '__init__.py'), 'w', encoding='utf-8') as f:
            f.write('')
        with open(os.path.join(td, 'typer.py'), 'w', encoding='utf-8') as f:
            # Mirror real colab-cli 0.8.1 typer.Exit: inherits RuntimeError, NOT SystemExit!
            f.write(
                'class Exit(RuntimeError):\n'
                '    def __init__(self, code=0):\n'
                '        super().__init__(code)\n'
                '        self.exit_code = code\n'
            )
        with open(os.path.join(pkg, 'state.py'), 'w', encoding='utf-8') as f:
            f.write(
                'class SessionState:\n'
                '    def __init__(self, **kw):\n'
                '        for k, v in kw.items():\n'
                '            setattr(self, k, v)\n'
            )
        store_file = os.path.join(td, 'store.json')
        if store_seed is not None:
            with open(store_file, 'w', encoding='utf-8') as f:
                json.dump(store_seed, f)
        counter_file = os.path.join(td, 'calls.json')
        with open(counter_file, 'w', encoding='utf-8') as f:
            json.dump({'exec_calls': 0, 'get_runtime_calls': 0}, f)
        with open(os.path.join(pkg, 'common.py'), 'w', encoding='utf-8') as f:
            f.write((
                'import datetime, json, os\n'
                'from colab_cli.state import SessionState\n'
                'STORE_FILE = %r\n'
                'COUNTER_FILE = %r\n'
                'RAISE_ADD = %r\n'
                'def _bump(k):\n'
                '    d = json.load(open(COUNTER_FILE, "r", encoding="utf-8"))\n'
                '    d[k] = d.get(k, 0) + 1\n'
                '    json.dump(d, open(COUNTER_FILE, "w", encoding="utf-8"))\n'
                '    return d[k]\n'
                'class _Store:\n'
                '    def _load(self):\n'
                '        if not os.path.isfile(STORE_FILE): return {}\n'
                '        raw = json.load(open(STORE_FILE, "r", encoding="utf-8"))\n'
                '        out = {}\n'
                '        for k, v in raw.items():\n'
                '            exp = v.get("token_expires_at")\n'
                '            if exp: v = dict(v, token_expires_at=datetime.datetime.fromisoformat(exp))\n'
                '            out[k] = SessionState(**v)\n'
                '        return out\n'
                '    def list(self): return self._load()\n'
                '    def get(self, name): return self._load().get(name)\n'
                '    def add(self, s):\n'
                '        if RAISE_ADD:\n'
                '            raise OSError("simulated store write failure")\n'
                '        d = self._load()\n'
                '        d[s.name] = s\n'
                '        ser = {}\n'
                '        for k, v in d.items():\n'
                '            row = dict(v.__dict__)\n'
                '            if isinstance(row.get("token_expires_at"), datetime.datetime):\n'
                '                row["token_expires_at"] = row["token_expires_at"].isoformat()\n'
                '            ser[k] = row\n'
                '        json.dump(ser, open(STORE_FILE, "w", encoding="utf-8"))\n'
                '    def remove(self, name):\n'
                '        d = self._load(); d.pop(name, None)\n'
                '        ser = {}\n'
                '        for k, v in d.items():\n'
                '            row = dict(v.__dict__)\n'
                '            if isinstance(row.get("token_expires_at"), datetime.datetime):\n'
                '                row["token_expires_at"] = row["token_expires_at"].isoformat()\n'
                '            ser[k] = row\n'
                '        json.dump(ser, open(STORE_FILE, "w", encoding="utf-8"))\n'
                'class _Proxy:\n'
                '    def __init__(self, tok="tok-old", ttl=300):\n'
                '        self.url = "https://proxy.example/r-known"\n'
                '        self.token = tok\n'
                '        self.token_expires_in_seconds = ttl\n'
                '    def expires_at(self):\n'
                '        return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=self.token_expires_in_seconds)\n'
                'class _Assign:\n'
                '    def __init__(self, ep="r-known", rt="runtimes/r-known", tok="tok-old", ttl=300):\n'
                '        self.name = rt\n'
                '        self.endpoint = ep\n'
                '        self.accelerator = "G4"\n'
                '        self.variant = "GPU"\n'
                '        self.machine_shape = "STANDARD"\n'
                '        self.runtime_proxy_info = _Proxy(tok=tok, ttl=ttl)\n'
                'class _Client:\n'
                '    def list_assignments(self):\n'
                '        return [_Assign()]\n'
                '    def get_runtime(self, n):\n'
                '        _bump("get_runtime_calls")\n'
                '        return _Assign(tok="tok-fresh-get-runtime", ttl=3600)\n'
                'class _State:\n'
                '    store = _Store()\n'
                '    client = _Client()\n'
                '    def prune_session(self, name): self.store.remove(name)\n'
                'state = _State()\n'
                'def _apply_proxy_info(s, rpi):\n'
                '    s.token = rpi.token; s.url = rpi.url; s.token_expires_at = rpi.expires_at()\n'
            ) % (store_file, counter_file, bool(store_add_raises)))
        with open(os.path.join(cmds, '__init__.py'), 'w', encoding='utf-8') as f:
            f.write('')
        with open(os.path.join(cmds, 'execution.py'), 'w', encoding='utf-8') as f:
            f.write((
                'import sys, typer\n'
                'from colab_cli.common import state, _bump\n'
                'BEHAVIOR = %r\n'
                'def exec_command(session=None, file=None, output_image=None, timeout=30.0, env=None):\n'
                '    n = _bump("exec_calls")\n'
                '    code = sys.stdin.read()\n'
                '    s = state.store.get(session)\n'
                '    if BEHAVIOR == "auth_fail_once_then_ok":\n'
                '        if n == 1:\n'
                '            print(f"[colab] Session \'{session}\' appears to be lost (404/401). Cleaning up.")\n'
                '            state.prune_session(session)\n'
                '            raise typer.Exit(1)\n'
                '        assert s is not None and s.token == "tok-fresh-get-runtime", f"expected fresh token, got {getattr(s, \'token\', None)}"\n'
                '        print("EXEC_RETRIED_OK")\n'
                '        return\n'
                '    if BEHAVIOR == "remote_exit_7":\n'
                '        print("__VMX_STARTED__", flush=True)\n'
                '        print("__VMX_RC__=7", flush=True)\n'
                '        raise typer.Exit(7)\n'
                '    print("EXEC_OK:" + code.strip())\n'
            ) % (exec_behavior,))
        # Also stub core.colab_public_api wrapper to mark via_pub=True in subprocess without touching real config
        return store_file, counter_file

    def _sub_env(self, td):
        return {
            'PYTHONPATH': td + os.pathsep + ROOT,
            'HOME': td,
            'USERPROFILE': td,
            'XDG_CONFIG_HOME': td,
        }

    def test_list_runtimes_store_add_oserror_still_reports_cloud_alive(self):
        with tempfile.TemporaryDirectory() as td:
            self._write_fake_colab_pkg(td, store_add_raises=True)
            with mock.patch.dict(os.environ, self._sub_env(td), clear=False):
                res = g4_allocator.run_list_runtimes_subprocess(
                    sys.executable,
                    session_name='llm-ds41',
                    timeout=20,
                    expected_endpoint='r-known',
                    expected_runtime_name='runtimes/r-known',
                    restore_if_missing=True,
                )
            self.assertTrue(res.get('ok'), res)
            self.assertTrue(res.get('cloud_alive'), 'cloud_alive must be True even when store.add fails: %r' % (res,))
            self.assertTrue(res.get('session_alive'), 'session_alive must NOT report gone on local store OSError: %r' % (res,))
            self.assertFalse(res.get('restored'), res)
            self.assertTrue(res.get('restore_error'), 'restore_error should record store.add failure: %r' % (res,))
            self.assertEqual(res.get('orphans'), [], 'our own live runtime must not be misclassified as orphan: %r' % (res,))

    def test_list_runtimes_rejects_stale_wrong_local_session_identity(self):
        with tempfile.TemporaryDirectory() as td:
            # Local store has llm-ds41 pointing to r-known, while caller asks for expected_endpoint='r-other-expected'
            self._write_fake_colab_pkg(td, store_seed={
                'llm-ds41': {'name': 'llm-ds41', 'endpoint': 'r-known', 'url': 'https://proxy.example/r-known', 'token': 'tok-old'}
            })
            with mock.patch.dict(os.environ, self._sub_env(td), clear=False):
                res = g4_allocator.run_list_runtimes_subprocess(
                    sys.executable,
                    session_name='llm-ds41',
                    timeout=20,
                    expected_endpoint='r-other-expected',
                    expected_runtime_name='runtimes/r-other-expected',
                    restore_if_missing=False,
                )
            self.assertTrue(res.get('ok'), res)
            self.assertFalse(res.get('session_alive'), 'stale local session pointing to wrong endpoint must not match expected runtime: %r' % (res,))
            self.assertTrue(res.get('identity_mismatch'), res)

    def test_exec_public_api_catches_typer_exit_and_enforces_safe_retry(self):
        # Case A: allow_auth_retry=True + pre-exec 401 prune raises typer.Exit(1) -> refreshes via get_runtime & retries once
        with tempfile.TemporaryDirectory() as td:
            _, counter_file = self._write_fake_colab_pkg(
                td,
                store_seed={'llm-ds41': {'name': 'llm-ds41', 'endpoint': 'r-known', 'url': 'https://proxy.example/r-known', 'token': 'tok-old', 'token_expires_at': '2099-01-01T00:00:00+00:00'}},
                exec_behavior='auth_fail_once_then_ok',
            )
            # Make wrap_state_for_public_api think Public API is active by writing minimal fake public_api marker via sitecustomize
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import core.colab_public_api as cpa\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, self._sub_env(td), clear=False):
                rc, out = g4_allocator.run_exec_public_api_subprocess(
                    sys.executable,
                    'llm-ds41',
                    'print("hb")',
                    exec_timeout=15,
                    proc_timeout=20,
                    expected_endpoint='r-known',
                    expected_runtime_name='runtimes/r-known',
                    allow_auth_retry=True,
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                counts = json.load(cf)
            self.assertEqual(rc, 0, 'pre-exec auth failure should refresh and succeed: %s' % out)
            self.assertIn('EXEC_RETRIED_OK', out)
            self.assertEqual(counts['exec_calls'], 2)
            self.assertGreaterEqual(counts['get_runtime_calls'], 1, 'should refresh via exact get_runtime')

        # Case B: remote shell exits 7 -> MUST return rc=7 and NEVER replay (exec_calls == 1) even if allow_auth_retry=True
        with tempfile.TemporaryDirectory() as td:
            _, counter_file = self._write_fake_colab_pkg(
                td,
                store_seed={'llm-ds41': {'name': 'llm-ds41', 'endpoint': 'r-known', 'url': 'https://proxy.example/r-known', 'token': 'tok-old', 'token_expires_at': '2099-01-01T00:00:00+00:00'}},
                exec_behavior='remote_exit_7',
            )
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import core.colab_public_api as cpa\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, self._sub_env(td), clear=False):
                rc, out = g4_allocator.run_exec_public_api_subprocess(
                    sys.executable,
                    'llm-ds41',
                    'exit7',
                    exec_timeout=15,
                    proc_timeout=20,
                    expected_endpoint='r-known',
                    expected_runtime_name='runtimes/r-known',
                    allow_auth_retry=True,
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                counts = json.load(cf)
            self.assertEqual(rc, 7, 'remote exit 7 must propagate real rc=7, got %s: %s' % (rc, out))
            self.assertEqual(counts['exec_calls'], 1, 'MUST NOT replay command that already started executing')

        # Case C: allow_auth_retry=False (default for non-idempotent commands) -> NEVER replays even on typer.Exit(1)
        with tempfile.TemporaryDirectory() as td:
            _, counter_file = self._write_fake_colab_pkg(
                td,
                store_seed={'llm-ds41': {'name': 'llm-ds41', 'endpoint': 'r-known', 'url': 'https://proxy.example/r-known', 'token': 'tok-old', 'token_expires_at': '2099-01-01T00:00:00+00:00'}},
                exec_behavior='auth_fail_once_then_ok',
            )
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import core.colab_public_api as cpa\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, self._sub_env(td), clear=False):
                rc, out = g4_allocator.run_exec_public_api_subprocess(
                    sys.executable,
                    'llm-ds41',
                    'boot_cmd',
                    exec_timeout=15,
                    proc_timeout=20,
                    expected_endpoint='r-known',
                    expected_runtime_name='runtimes/r-known',
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                counts = json.load(cf)
            self.assertEqual(rc, 1, out)
            self.assertEqual(counts['exec_calls'], 1, 'default allow_auth_retry=False must never replay')

    def test_vmx_propagates_remote_shell_exit_code(self):
        # Execute the exact Python snippet generated by vmx() inside a clean subprocess
        def fake_colab(args, timeout=120, input=None):
            p = subprocess.run([sys.executable, '-c', input], capture_output=True, text=True, timeout=15)
            return p.returncode, (p.stdout or '') + (p.stderr or '')

        with mock.patch.object(llm, 'colab', side_effect=fake_colab), \
                mock.patch.object(llm, '_public_api_colab_py', return_value=None):
            rc, out = llm.vmx('python -c "import sys; print(\'boom\'); sys.exit(7)"', 15)
        self.assertEqual(rc, 7, 'vmx must propagate remote shell exit code 7, got %s (out=%r)' % (rc, out))
        self.assertIn('boom', out)
        self.assertNotIn('__VMX_RC__', out)

    def test_async_heartbeat_and_usage_reject_cross_session_epoch(self):
        mgr = llm.Manager()
        mgr.state = 'ready'
        mgr.tunnel_ok = True
        mgr.sess = {'name': 'llm-ds41', 't0': 1000.0, 'endpoint': 'r-gen1'}
        mgr.last_heartbeat = 100.0
        mgr.live_balance = None
        mgr.live_cu_rate = None

        hb_started = threading.Event()
        hb_release = threading.Event()

        def slow_vmx(*args, **kwargs):
            hb_started.set()
            hb_release.wait(3.0)
            return 0, ''

        usage_started = threading.Event()
        usage_release = threading.Event()

        def slow_usage():
            usage_started.set()
            usage_release.wait(3.0)
            return 111.0, 9.5

        with mock.patch.object(llm, 'vmx', side_effect=slow_vmx), \
                mock.patch.object(llm, 'usage', side_effect=slow_usage), \
                mock.patch.object(llm, 'save_session'):
            self.assertTrue(mgr._send_kernel_heartbeat_async())
            self.assertTrue(hb_started.wait(2.0))
            if hasattr(mgr, '_poll_usage_async'):
                mgr._poll_usage_async()
                self.assertTrue(usage_started.wait(2.0))

            # Advance to a brand new session generation BEFORE epoch 1 callbacks return!
            with mgr.cond:
                mgr._session_epoch = getattr(mgr, '_session_epoch', 0) + 1
                mgr.sess = {'name': 'llm-ds41', 't0': 2000.0, 'endpoint': 'r-gen2'}
                mgr.last_heartbeat = 500.0
                mgr.live_balance = 800.0
                mgr.live_cu_rate = None
                mgr._rate_samples = []

            hb_release.set()
            usage_release.set()
            time.sleep(0.15)

        self.assertEqual(mgr.last_heartbeat, 500.0, 'stale epoch heartbeat must not overwrite new session last_heartbeat')
        self.assertEqual(mgr.live_balance, 800.0, 'stale epoch usage must not overwrite new session live_balance')
        self.assertIsNone(mgr.live_cu_rate, 'stale epoch usage must not pollute new session live_cu_rate')


# ==============================================================================
# P1-3: Auth boundary on Handler.route (no unauthed fallback with master key)
# ==============================================================================
class TestP1AuthBoundary(unittest.TestCase):
    def test_handler_route_denies_unauthed_internal_and_native_paths(self):
        with tempfile.TemporaryDirectory() as td:
            key_file = os.path.join(td, 'key')
            master_key = 'sk-master-boundary-test-123456'
            with open(key_file, 'w', encoding='utf-8') as f:
                f.write(master_key)

            forwarded = []

            class FakeUpstream(http.server.BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass

                def _rec(self):
                    ln = int(self.headers.get('Content-Length') or 0)
                    raw = self.rfile.read(ln) if ln > 0 else b''
                    forwarded.append((self.command, self.path, self.headers.get('Authorization', ''), raw))
                    body = json.dumps({'ok': True, 'path': self.path}).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                do_GET = _rec
                do_POST = _rec

            up_srv = socketserver.ThreadingTCPServer(('127.0.0.1', 0), FakeUpstream)
            up_port = up_srv.server_address[1]
            threading.Thread(target=up_srv.serve_forever, daemon=True).start()

            auth_mgr = auth_mod.AuthManager(td)
            auth_mgr.ensure_initialized()
            ck = auth_mgr.add_client_key('regular-client', allow_cold_start=False, rpm_limit=60)
            client_tok = ck['raw_key']
            iso_ledger = ledger_mod.BillingLedger(td)

            mgr = llm.Manager()
            mgr.state = 'ready'
            mgr.tunnel_ok = True
            mgr.port = up_port
            mgr.sess = {'name': 'llm-ds41', 't0': time.time(), 'stages': {'allocated': 1.0}}

            srv = llm.Server(('127.0.0.1', 0), llm.Handler)
            srv.mgr = mgr
            port = srv.server_port
            threading.Thread(target=srv.serve_forever, daemon=True).start()

            def call(method, path, token=None, body=None):
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                hdrs = {}
                if token:
                    hdrs['Authorization'] = 'Bearer ' + token
                if body is not None:
                    hdrs['Content-Type'] = 'application/json'
                conn.request(method, path, body=body, headers=hdrs)
                r = conn.getresponse()
                data = r.read()
                st = r.status
                conn.close()
                return st, data

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'KEY_FILE', key_file), \
                    mock.patch.object(llm, 'LOG', os.path.join(td, 'llm.log')), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'get_auth', return_value=auth_mgr), \
                    mock.patch.object(llm, 'get_ledger', return_value=iso_ledger), \
                    mock.patch.dict(llm._cache, {}, clear=True):
                try:
                    # 1. Unauthenticated internal endpoints MUST be rejected & NEVER reach upstream
                    st_m, _ = call('GET', '/_gate/metrics')
                    self.assertIn(st_m, (401, 403, 404), 'unauthed GET /_gate/metrics must be rejected, got %d' % st_m)

                    st_c, _ = call('GET', '/_gate/crash-report')
                    self.assertIn(st_c, (401, 403, 404), 'unauthed GET /_gate/crash-report must be rejected, got %d' % st_c)

                    st_nat, _ = call('POST', '/completion', body=b'{"prompt":"hi"}')
                    self.assertIn(st_nat, (401, 403, 404), 'unauthed POST /completion must be rejected, got %d' % st_nat)

                    st_slots, _ = call('GET', '/slots')
                    self.assertIn(st_slots, (401, 403, 404), 'unauthed GET /slots must be rejected, got %d' % st_slots)

                    # 2. Even with valid client key, internal /_gate/* MUST be blocked
                    st_cm, _ = call('GET', '/_gate/metrics', token=client_tok)
                    self.assertEqual(st_cm, 403, 'client key GET /_gate/metrics must be 403, got %d' % st_cm)

                    self.assertEqual(forwarded, [], 'NO blocked route may reach upstream VM gate: %r' % (forwarded,))

                    # 3. Verified public/health/OpenAI routes MUST still succeed
                    st_hz, _ = call('GET', '/healthz')
                    self.assertEqual(st_hz, 200)
                    st_h, _ = call('GET', '/health')
                    self.assertEqual(st_h, 200)
                    st_mod, _ = call('GET', '/v1/models', token=client_tok)
                    self.assertEqual(st_mod, 200)
                    st_chat, _ = call('POST', '/v1/chat/completions', token=client_tok, body=b'{"model":"ds41","messages":[{"role":"user","content":"hi"}]}')
                    self.assertEqual(st_chat, 200)
                    self.assertEqual(len(forwarded), 1)
                    self.assertEqual(forwarded[0][1], '/v1/chat/completions')
                    _wait_until(lambda: _file_contains(os.path.join(td, 'llm.log'), '/v1/chat/completions'), timeout=1.5)
                finally:
                    srv.shutdown()
                    srv.server_close()
                    up_srv.shutdown()
                    up_srv.server_close()


# ==============================================================================
# P1-4: SSE cancel reader-thread leak & queued request stop isolation
# ==============================================================================
class TestP1SseCancelAndQueueLifecycle(unittest.TestCase):
    def test_pipe_stream_broken_pipe_with_full_queue_terminates_reader_thread(self):
        class FloodResp:
            status = 200

            def __init__(self):
                self.closed = False
                self.reads = 0

            def getheader(self, name, default=None):
                if name.lower() == 'content-type':
                    return 'text/event-stream'
                return default

            def read1(self, n):
                if self.closed:
                    return b''
                self.reads += 1
                return b'data: {"choices":[{"delta":{"content":"x"}}]}\n\n'

            read = read1

            def close(self):
                self.closed = True

        class SlowBrokenWfile:
            def __init__(self):
                self.writes = 0

            def write(self, data):
                self.writes += 1
                if self.writes == 1:
                    time.sleep(0.15)  # Give fast reader time to saturate Queue(maxsize=32)
                if self.writes >= 2:
                    raise BrokenPipeError('simulated client disconnect')

            def flush(self):
                pass

        class DummyConn:
            sock = None

            def close(self):
                pass

        h = object.__new__(llm.Handler)
        h.wfile = SlowBrokenWfile()
        h.connection = None
        h.close_connection = False
        h.server = type('_S', (), {'mgr': llm.Manager()})()

        before_threads = set(threading.enumerate())
        resp = FloodResp()
        meta = h.pipe_stream(resp, DummyConn(), True, stream=True, req_id='req-flood-1', model='ds41')
        self.assertEqual(meta['status'], 499)
        self.assertEqual(meta['outcome'], 'client_cancelled')

        # Reader thread spawned inside pipe_stream MUST exit promptly (no blocked Queue.put leak!)
        exited = _wait_until(lambda: not [t for t in threading.enumerate() if t not in before_threads and t.is_alive()], timeout=1.5)
        leaked = [t.name for t in threading.enumerate() if t not in before_threads and t.is_alive()]
        self.assertTrue(exited, 'pipe_stream leaked live reader thread(s) after 499: %r' % (leaked,))

    def test_normal_stop_cancels_queued_requests_without_migrating_to_new_gpu(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = llm.Manager()
            mgr.state = 'ready'
            mgr.tunnel_ok = True
            from core import inference_queue as iq_mod
            r1 = iq_mod.InferenceRequest('r1', 'k1', '/v1/chat/completions', 'ds41', True)
            r2 = iq_mod.InferenceRequest('r2', 'k1', '/v1/chat/completions', 'ds41', True)
            r3 = iq_mod.InferenceRequest('r3', 'k1', '/v1/chat/completions', 'ds41', True)
            self.assertEqual(mgr.queue.acquire(r1)[0], 'ok')
            self.assertEqual(mgr.queue.acquire(r2)[0], 'ok')

            q_out = {}
            def _waiter():
                q_out['res'] = mgr.queue.acquire(r3, poll_interval=0.05)

            wt = threading.Thread(target=_waiter, daemon=True)
            wt.start()
            self.assertTrue(_wait_until(lambda: mgr.queue.snapshot()['queued'] == 1, timeout=1.5))

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', os.path.join(td, 'session.json')), \
                    mock.patch.object(llm, 'LOG', os.path.join(td, 'llm.log')), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'stop_cloud', return_value=False):
                mgr._stop('manual down')

            wt.join(timeout=2.0)
            self.assertFalse(wt.is_alive(), 'queued task must unblock promptly when GPU stops')
            self.assertEqual(q_out.get('res'), ('cancelled', 'vm_stopped'))


# ==============================================================================
# P1-5: Model file integrity in vm/pfetch.py & vm/jobs.py
# ==============================================================================
class TestP1PfetchIntegrity(unittest.TestCase):
    def _start_range_server(self, payload, mode='good'):
        class RangeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                rng = self.headers.get('Range', '')
                total = len(payload)
                if rng == 'bytes=0-0':
                    self.send_response(206)
                    self.send_header('Content-Range', 'bytes 0-0/%d' % total)
                    self.send_header('Content-Length', '1')
                    self.end_headers()
                    self.wfile.write(payload[:1])
                    return
                if not rng.startswith('bytes='):
                    self.send_response(200)
                    self.send_header('Content-Length', str(total))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                s_str, e_str = rng[6:].split('-', 1)
                s, e = int(s_str), int(e_str)
                chunk = payload[s:e + 1]
                if mode == 'wrong_offset' and s > 0:
                    # Returns 206 with WRONG Content-Range offset (0..len-1) and exact same byte length!
                    bad_chunk = payload[0:len(chunk)]
                    self.send_response(206)
                    self.send_header('Content-Range', 'bytes 0-%d/%d' % (len(bad_chunk) - 1, total))
                    self.send_header('Content-Length', str(len(bad_chunk)))
                    self.end_headers()
                    self.wfile.write(bad_chunk)
                    return
                if mode == 'http_200':
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                    return
                if mode == 'short_body' and s > 0:
                    short = chunk[:-17]
                    self.send_response(206)
                    self.send_header('Content-Range', 'bytes %d-%d/%d' % (s, e, total))
                    self.send_header('Content-Length', str(len(short)))
                    self.end_headers()
                    self.wfile.write(short)
                    return
                self.send_response(206)
                self.send_header('Content-Range', 'bytes %d-%d/%d' % (s, e, total))
                self.send_header('Content-Length', str(len(chunk)))
                self.end_headers()
                self.wfile.write(chunk)

        srv = socketserver.ThreadingTCPServer(('127.0.0.1', 0), RangeHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, srv.server_address[1]

    def _run_pfetch(self, td, url, size, sha256=None, chunk_mb=1):
        dest = os.path.join(td, 'model.gguf')
        job = {'url': url, 'dest': dest, 'dest_size': size, 'src_off': 0, 'dest_off': 0, 'size': size}
        if sha256 is not None:
            job['sha256'] = sha256
        jobs_path = os.path.join(td, 'jobs.json')
        with open(jobs_path, 'w', encoding='utf-8') as f:
            json.dump([job], f)
        p = subprocess.run(
            [sys.executable, os.path.join(ROOT, 'vm', 'pfetch.py'), jobs_path, '--workers', '2', '--chunk-mb', str(chunk_mb)],
            capture_output=True, text=True, timeout=30,
        )
        return p.returncode, (p.stdout or '') + (p.stderr or ''), dest

    def test_pfetch_rejects_wrong_content_range_offset(self):
        # 2 MiB payload with distinct chunks so chunk 0 != chunk 1
        payload = (b'A' * (1 << 20)) + (b'B' * (1 << 20))
        srv, port = self._start_range_server(payload, mode='wrong_offset')
        try:
            with tempfile.TemporaryDirectory() as td:
                rc, out, _ = self._run_pfetch(td, 'http://127.0.0.1:%d/f.gguf' % port, len(payload), chunk_mb=1)
            self.assertNotEqual(rc, 0, 'pfetch MUST reject 206 with mismatched Content-Range offset! out=%s' % out)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_pfetch_good_download_and_sha256_verification(self):
        payload = (b'GGUF' + b'X' * ((1 << 20) - 4)) + (b'Y' * (1 << 20))
        good_sha = hashlib.sha256(payload).hexdigest()
        srv, port = self._start_range_server(payload, mode='good')
        try:
            with tempfile.TemporaryDirectory() as td:
                rc, out, dest = self._run_pfetch(td, 'http://127.0.0.1:%d/f.gguf' % port, len(payload), sha256=good_sha, chunk_mb=1)
                self.assertEqual(rc, 0, out)
                with open(dest, 'rb') as f:
                    self.assertEqual(f.read(), payload)

            with tempfile.TemporaryDirectory() as td:
                rc_bad, out_bad, _ = self._run_pfetch(td, 'http://127.0.0.1:%d/f.gguf' % port, len(payload), sha256='0' * 64, chunk_mb=1)
                self.assertNotEqual(rc_bad, 0, 'pfetch MUST fail on SHA256 mismatch! out=%s' % out_bad)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_jobs_includes_sha256_for_1214_and_omits_for_1017(self):
        j1214 = vm_jobs.build_jobs('backbone', '/tmp/m', model_gen='1214', uncensor='1', engram_mode='full')
        self.assertTrue(all(len(str(j.get('sha256') or '')) == 64 for j in j1214), j1214)
        j1214_eg = vm_jobs.build_jobs('engram', '/tmp/m', model_gen='1214', uncensor='1', engram_mode='full')
        self.assertEqual(len(str(j1214_eg[0].get('sha256') or '')), 64)
        j1017 = vm_jobs.build_jobs('backbone', '/tmp/m', model_gen='1017', uncensor='1', engram_mode='full')
        self.assertTrue(all(not j.get('sha256') for j in j1017), j1017)


# ==============================================================================
# P1-6: Crash report durable persistence & independent idempotent ACK
# ==============================================================================
class TestP1CrashReportDurabilityAndAck(unittest.TestCase):
    def test_append_crash_report_os_replace_failure_returns_none_and_skips_ack(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, 'llm.log')
            rep = {'crash_id': 9, 'at': '2026-12-27 10:00:00', 'classified_cause': 'oom_killer', 'boot_uptime_s': 100.0}
            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm.os, 'replace', side_effect=OSError('simulated replace error')):
                saved = llm.append_crash_report(rep)
            self.assertIsNone(saved, 'append_crash_report MUST return None when os.replace fails')
            self.assertFalse(os.path.exists(os.path.join(td, 'crash_reports.jsonl')))

            # Verify _pull_crash_report_async does NOT mark fetched, notify success, or ACK VM on save failure
            mgr = llm.Manager()
            mgr.state = 'ready'
            mgr.tunnel_ok = True
            mgr.port = 19991
            notifs = []
            ack_calls = []
            mgr.on_notify = lambda k, t, m: notifs.append((k, t, m))
            ckey = (1000.0, 9)
            mgr._fetching_crash_key = ckey
            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'fetch_vm_crash_report', return_value=rep), \
                    mock.patch.object(llm, 'append_crash_report', return_value=None), \
                    mock.patch.object(llm, 'ack_vm_crash_report', side_effect=lambda *a, **kw: (ack_calls.append(a), True)[1], create=True):
                mgr._pull_crash_report_async(19991, mgr._metrics_epoch, ckey)
                self.assertTrue(_wait_until(
                    lambda: mgr._fetching_crash_key is None and _file_contains(log_path, 'local save failed'),
                    timeout=2.0,
                ))
            self.assertIsNone(mgr._fetched_crash_key, 'must not mark crash fetched when local save failed')
            self.assertEqual(ack_calls, [], 'must not ACK VM when local save failed')
            self.assertEqual(notifs, [], 'must not emit success notification when local save failed')

    def test_gate_crash_report_get_is_readonly_and_post_ack_is_separate_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            sec_dir = os.path.join(td, 'secrets')
            res_dir = os.path.join(td, 'res')
            os.makedirs(sec_dir, exist_ok=True)
            os.makedirs(res_dir, exist_ok=True)
            master_key = 'sk-master-ack-test'
            client_key = 'sk-client-ack-test'
            with open(os.path.join(sec_dir, 'key'), 'w', encoding='utf-8') as f:
                f.write(master_key)
            with open(os.path.join(sec_dir, 'client_keys.json'), 'w', encoding='utf-8') as f:
                json.dump([{'sha256': hashlib.sha256(client_key.encode()).hexdigest(), 'enabled': True}], f)
            with open(os.path.join(res_dir, 'crash_report.json'), 'w', encoding='utf-8') as f:
                json.dump({'crash_id': 7, 'classified_cause': 'oom_killer'}, f)

            listen_port = _free_port()
            ready_evt = threading.Event()
            stop_holder = {}

            def _run():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                stop_evt = asyncio.Event()
                stop_holder['loop'] = loop
                stop_holder['evt'] = stop_evt

                async def _srv():
                    with mock.patch.object(vm_gate, 'MASTER_KEY_FILE', os.path.join(sec_dir, 'key')), \
                            mock.patch.object(vm_gate, 'CLIENT_KEYS_FILE', os.path.join(sec_dir, 'client_keys.json')), \
                            mock.patch.object(vm_gate, 'ACTIVITY_FILE', os.path.join(res_dir, 'activity.json')), \
                            mock.patch.object(vm_gate, 'RES_DIR', res_dir), \
                            mock.patch.object(vm_gate, 'STATE', vm_gate.GateState()):
                        srv = await asyncio.start_server(vm_gate.handle, '127.0.0.1', listen_port)
                        ready_evt.set()
                        async with srv:
                            await stop_evt.wait()

                loop.run_until_complete(_srv())
                loop.close()

            t = threading.Thread(target=_run, daemon=True)
            t.start()
            self.assertTrue(ready_evt.wait(3.0))
            ack_file = os.path.join(res_dir, 'crash_report_acked')
            try:
                # 1. GET /_gate/crash-report is read-only: MUST NOT create crash_report_acked!
                conn = http.client.HTTPConnection('127.0.0.1', listen_port, timeout=3)
                conn.request('GET', '/_gate/crash-report', headers={'Authorization': 'Bearer ' + master_key})
                r = conn.getresponse()
                body = json.loads(r.read().decode())
                conn.close()
                self.assertEqual(r.status, 200)
                self.assertEqual(body['crash_id'], 7)
                self.assertFalse(os.path.exists(ack_file), 'GET /_gate/crash-report MUST NOT write crash_report_acked before durable save!')

                # 2. Client key POST /_gate/crash-report/ack -> 403
                conn = http.client.HTTPConnection('127.0.0.1', listen_port, timeout=3)
                conn.request('POST', '/_gate/crash-report/ack', body=b'{"crash_id":7}', headers={'Authorization': 'Bearer ' + client_key, 'Content-Type': 'application/json'})
                r2 = conn.getresponse()
                r2.read()
                conn.close()
                self.assertEqual(r2.status, 403)
                self.assertFalse(os.path.exists(ack_file))

                # 3. Master key POST /_gate/crash-report/ack -> 200, writes ack=7, idempotent & monotonic
                for cid, want in ((7, '7'), (7, '7'), (5, '7'), (9, '9')):
                    conn = http.client.HTTPConnection('127.0.0.1', listen_port, timeout=3)
                    conn.request('POST', '/_gate/crash-report/ack', body=json.dumps({'crash_id': cid}).encode(), headers={'Authorization': 'Bearer ' + master_key, 'Content-Type': 'application/json'})
                    r3 = conn.getresponse()
                    r3.read()
                    conn.close()
                    self.assertEqual(r3.status, 200)
                    with open(ack_file, encoding='utf-8') as f:
                        self.assertEqual(f.read().strip(), want)
            finally:
                stop_holder['loop'].call_soon_threadsafe(stop_holder['evt'].set)
                t.join(timeout=3.0)

    def test_concurrent_append_crash_report_preserves_history(self):
        with tempfile.TemporaryDirectory() as td:
            errs = []
            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'LOG', os.path.join(td, 'llm.log')), \
                    mock.patch.object(llm, 'ECHO', [False]):
                def _w(idx):
                    try:
                        for j in range(10):
                            res = llm.append_crash_report({'crash_id': idx * 100 + j, 'classified_cause': 'test_%d_%d' % (idx, j)})
                            if not res:
                                errs.append('returned None')
                    except BaseException as exc:
                        errs.append(repr(exc))
                t1 = threading.Thread(target=_w, args=(1,))
                t2 = threading.Thread(target=_w, args=(2,))
                t1.start(); t2.start()
                t1.join(5.0); t2.join(5.0)
                rows = llm.read_crash_reports(50)
            self.assertEqual(errs, [], 'concurrent append_crash_report errors: %r' % (errs,))
            self.assertEqual(len(rows), 20, 'concurrent pre-OOM + crash writes lost entries: got %d/20' % len(rows))


# ==============================================================================
# Bidirectional recovery, edge-case, real colab-cli 0.8.1 typer.Exit & E2E tests
# ==============================================================================
class TestP1BidirectionalRecoveryAndFaultInjection(unittest.TestCase):
    def test_stop_cloud_recovery_from_unknown_to_confirmed_gone_settles_once(self):
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            nbh_path = os.path.join(td, 'allocator_nbh.json')
            sess = {
                'name': 'llm-ds41',
                't0': time.time() - 600,
                'stages': {'allocated': 10.0},
                'endpoint': 'r-recover-1',
                'runtime_name': 'runtimes/r-recover-1',
                'balance_start': 400.0,
            }
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump(sess, f)
            with open(nbh_path, 'w', encoding='utf-8') as f:
                json.dump({'nbh': '22222222-2222-2222-2222-222222222222', 'runtime_id': 'runtimes/r-recover-1'}, f)

            fake_tunnel = type('_T', (), {'status': lambda self: {'mode': 'gateway', 'running': False}})()
            iso_ledger = ledger_mod.BillingLedger(td)
            stop_targets = []

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'usage', return_value=(398.5, 9.0)), \
                    mock.patch.object(llm, 'vmx', return_value=(0, 'CLEANED')), \
                    mock.patch.object(llm, 'kill_rec'), \
                    mock.patch.object(llm, 'get_tunnel', return_value=fake_tunnel), \
                    mock.patch.object(llm, 'get_ledger', return_value=iso_ledger), \
                    mock.patch.object(llm, '_public_api_colab_py', return_value='fake-py'), \
                    mock.patch.object(g4_allocator, 'run_stop_session_subprocess', side_effect=lambda *a, **kw: (stop_targets.append(kw), True)[1]), \
                    mock.patch.object(llm.time, 'sleep'):
                # Round 1: cloud probe unknown -> preserved, zero settlement
                with mock.patch.object(llm, 'probe_session_state', return_value='unknown'):
                    still1 = llm.stop_cloud(llm.load_session(), 'manual down')
                self.assertTrue(still1)
                self.assertTrue(os.path.isfile(sess_path))
                self.assertTrue(os.path.isfile(nbh_path))
                self.assertEqual(len(iso_ledger.list_sessions()), 0)
                self.assertTrue(all(t.get('runtime_name') == 'runtimes/r-recover-1' for t in stop_targets))

                # Round 2: cloud probe confirms gone -> settles ledger ONCE, cleans session & matching nbh
                with mock.patch.object(llm, 'probe_session_state', return_value='gone'):
                    still2 = llm.stop_cloud(llm.load_session(), 'retrying the stop')
                self.assertFalse(still2)
                self.assertFalse(os.path.exists(sess_path))
                self.assertFalse(os.path.exists(nbh_path))
                self.assertEqual(len(iso_ledger.list_sessions()), 1)

    def test_real_installed_colab_cli_typer_exit_if_present(self):
        colab_py = g4_allocator.find_colab_python()
        if not colab_py or not os.path.isfile(colab_py):
            self.skipTest('google-colab-cli python not installed on this host')
        with tempfile.TemporaryDirectory() as td:
            counter_file = os.path.join(td, 'cnt.json')
            with open(counter_file, 'w', encoding='utf-8') as f:
                json.dump({'exec_calls': 0, 'get_runtime_calls': 0}, f)
            # Isolated sitecustomize hooks ONLY in-memory objects inside subprocess; zero real config/network!
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write((
                    'import datetime, json, os, sys, typer\n'
                    'import colab_cli.common as cc\n'
                    'import colab_cli.commands.execution as ce\n'
                    'from colab_cli.state import SessionState\n'
                    'import core.colab_public_api as cpa\n'
                    'CNT = %r\n'
                    'MODE = os.environ.get("TEST_REAL_TYPER_MODE", "auth_retry")\n'
                    'def _bump(k):\n'
                    '    with open(CNT, "r", encoding="utf-8") as fh: d = json.load(fh)\n'
                    '    d[k] = d.get(k, 0) + 1\n'
                    '    with open(CNT, "w", encoding="utf-8") as fh: json.dump(d, fh)\n'
                    '    return d[k]\n'
                    'class _MemStore:\n'
                    '    def __init__(self): self._d = {"llm-ds41": SessionState(name="llm-ds41", endpoint="r-real", url="https://p.example/r-real", token="old", token_expires_at=datetime.datetime(2099,1,1,tzinfo=datetime.timezone.utc))}\n'
                    '    def list(self): return dict(self._d)\n'
                    '    def get(self, n): return self._d.get(n)\n'
                    '    def add(self, s): self._d[s.name] = s\n'
                    '    def remove(self, n): self._d.pop(n, None)\n'
                    'class _Proxy:\n'
                    '    def __init__(self, tok, ttl): self.url = "https://p.example/r-real"; self.token = tok; self.token_expires_in_seconds = ttl\n'
                    '    def expires_at(self): return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=self.token_expires_in_seconds)\n'
                    'class _Assign:\n'
                    '    def __init__(self, tok="old", ttl=300):\n'
                    '        self.name = "runtimes/r-real"; self.endpoint = "r-real"; self.accelerator = "G4"; self.variant = "GPU"; self.machine_shape = "STANDARD"\n'
                    '        self.runtime_proxy_info = _Proxy(tok, ttl)\n'
                    'class _Cli:\n'
                    '    def list_assignments(self): return [_Assign()]\n'
                    '    def get_runtime(self, n): _bump("get_runtime_calls"); return _Assign(tok="fresh-real", ttl=3600)\n'
                    'cc.state._store = _MemStore()\n'
                    'cc.state._client = _Cli()\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                    'def _fake_exec(session=None, file=None, output_image=None, timeout=30.0, env=None):\n'
                    '    n = _bump("exec_calls")\n'
                    '    _ = sys.stdin.read()\n'
                    '    if MODE == "auth_retry":\n'
                    '        if n == 1:\n'
                    '            print(f"[colab] Session \'{session}\' appears to be lost (404/401). Cleaning up.")\n'
                    '            cc.state.store.remove(session)\n'
                    '            raise typer.Exit(1)\n'
                    '        s = cc.state.store.get(session)\n'
                    '        assert s is not None and s.token == "fresh-real"\n'
                    '        print("REAL_TYPER_RETRIED_OK")\n'
                    '        return\n'
                    '    print("__VMX_STARTED__", flush=True)\n'
                    '    print("__VMX_RC__=7", flush=True)\n'
                    '    raise typer.Exit(7)\n'
                    'ce.exec_command = _fake_exec\n'
                ) % (counter_file,))
            base_env = {
                'PYTHONPATH': td + os.pathsep + ROOT,
                'HOME': td,
                'USERPROFILE': td,
                'XDG_CONFIG_HOME': td,
                'TEST_REAL_TYPER_MODE': 'auth_retry',
            }
            with mock.patch.dict(os.environ, base_env, clear=False):
                rc1, out1 = g4_allocator.run_exec_public_api_subprocess(
                    colab_py, 'llm-ds41', 'print(1)', exec_timeout=15, proc_timeout=25,
                    expected_endpoint='r-real', expected_runtime_name='runtimes/r-real',
                    allow_auth_retry=True,
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                c1 = json.load(cf)
            self.assertEqual(rc1, 0, out1)
            self.assertIn('REAL_TYPER_RETRIED_OK', out1)
            self.assertEqual(c1['exec_calls'], 2)
            self.assertGreaterEqual(c1['get_runtime_calls'], 1)

            with open(counter_file, 'w', encoding='utf-8') as f:
                json.dump({'exec_calls': 0, 'get_runtime_calls': 0}, f)
            with mock.patch.dict(os.environ, dict(base_env, TEST_REAL_TYPER_MODE='exit7'), clear=False):
                rc2, out2 = g4_allocator.run_exec_public_api_subprocess(
                    colab_py, 'llm-ds41', 'print(7)', exec_timeout=15, proc_timeout=25,
                    expected_endpoint='r-real', expected_runtime_name='runtimes/r-real',
                    allow_auth_retry=True,
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                c2 = json.load(cf)
            self.assertEqual(rc2, 7, out2)
            self.assertEqual(c2['exec_calls'], 1)

    def test_sync_keys_and_watchdog_overrides_use_public_api_exec(self):
        exec_calls = []
        with tempfile.TemporaryDirectory() as td:
            auth_mgr = auth_mod.AuthManager(td)
            auth_mgr.ensure_initialized()
            mgr = llm.Manager()
            mgr.state = 'ready'
            mgr.sess = {'endpoint': 'r-sync-1', 'runtime_name': 'runtimes/r-sync-1'}
            with mock.patch.object(llm, '_public_api_colab_py', return_value='fake-py'), \
                    mock.patch.object(llm, 'probe_session_state', return_value='alive'), \
                    mock.patch.object(llm, 'get_auth', return_value=auth_mgr), \
                    mock.patch.object(llm, 'ACTIVE_MGR', [mgr]), \
                    mock.patch.object(llm, 'LOG', os.path.join(td, 'llm.log')), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(g4_allocator, 'run_exec_public_api_subprocess', side_effect=lambda *a, **kw: (exec_calls.append(kw), (0, 'KEYS_SYNCED WD_OVERRIDES_OK'))[1]):
                self.assertTrue(llm.sync_vm_client_keys())
                self.assertTrue(llm.push_vm_watchdog_overrides_async(mgr))
                wd_log = os.path.join(td, 'llm.log')
                self.assertTrue(_wait_until(
                    lambda: len(exec_calls) >= 2 and _file_contains(wd_log, 'watchdog overrides'),
                    timeout=2.0,
                ))
        self.assertEqual(len(exec_calls), 2)
        self.assertTrue(all(c.get('allow_auth_retry') is True for c in exec_calls))
        self.assertTrue(all(c.get('expected_endpoint') == 'r-sync-1' for c in exec_calls))

    def test_vm_gate_blocks_client_key_on_metrics_slots_and_native_completion(self):
        with tempfile.TemporaryDirectory() as td:
            sec_dir = os.path.join(td, 'secrets')
            res_dir = os.path.join(td, 'res')
            os.makedirs(sec_dir, exist_ok=True)
            os.makedirs(res_dir, exist_ok=True)
            master_key = 'sk-master-gate-bnd'
            client_key = 'sk-client-gate-bnd'
            with open(os.path.join(sec_dir, 'key'), 'w', encoding='utf-8') as f:
                f.write(master_key)
            with open(os.path.join(sec_dir, 'client_keys.json'), 'w', encoding='utf-8') as f:
                json.dump([{'sha256': hashlib.sha256(client_key.encode()).hexdigest(), 'enabled': True}], f)

            listen_port = _free_port()
            ready_evt = threading.Event()
            stop_holder = {}

            def _run():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                stop_evt = asyncio.Event()
                stop_holder['loop'] = loop
                stop_holder['evt'] = stop_evt

                async def _srv():
                    with mock.patch.object(vm_gate, 'MASTER_KEY_FILE', os.path.join(sec_dir, 'key')), \
                            mock.patch.object(vm_gate, 'CLIENT_KEYS_FILE', os.path.join(sec_dir, 'client_keys.json')), \
                            mock.patch.object(vm_gate, 'ACTIVITY_FILE', os.path.join(res_dir, 'activity.json')), \
                            mock.patch.object(vm_gate, 'RES_DIR', res_dir), \
                            mock.patch.object(vm_gate, 'STATE', vm_gate.GateState()):
                        srv = await asyncio.start_server(vm_gate.handle, '127.0.0.1', listen_port)
                        ready_evt.set()
                        async with srv:
                            await stop_evt.wait()

                loop.run_until_complete(_srv())
                loop.close()

            t = threading.Thread(target=_run, daemon=True)
            t.start()
            self.assertTrue(ready_evt.wait(3.0))
            try:
                for method, path, tok, want in (
                    ('GET', '/metrics', client_key, 403),
                    ('GET', '/slots', client_key, 403),
                    ('POST', '/completion', None, 401),
                    ('POST', '/completion', client_key, 404),
                    ('POST', '/completion', master_key, 404),
                ):
                    conn = http.client.HTTPConnection('127.0.0.1', listen_port, timeout=3)
                    hdrs = {'Authorization': 'Bearer ' + tok} if tok else {}
                    body = b'{"prompt":"hi"}' if method == 'POST' else None
                    if body:
                        hdrs['Content-Type'] = 'application/json'
                    conn.request(method, path, body=body, headers=hdrs)
                    r = conn.getresponse()
                    r.read()
                    conn.close()
                    self.assertEqual(r.status, want, '%s %s with tok=%s expected %d got %d' % (method, path, bool(tok), want, r.status))
            finally:
                stop_holder['loop'].call_soon_threadsafe(stop_holder['evt'].set)
                t.join(timeout=3.0)

    def test_pipe_stream_bidirectional_normal_error_truncated_and_prefill_cancel(self):
        class ScriptedResp:
            status = 200

            def __init__(self, chunks, block_evt=None):
                self._chunks = list(chunks)
                self._block = block_evt
                self.closed = False

            def getheader(self, name, default=None):
                return 'text/event-stream' if name.lower() == 'content-type' else default

            def read1(self, n):
                if self._block is not None:
                    self._block.wait(3.0)
                    return b''
                if self.closed or not self._chunks:
                    return b''
                return self._chunks.pop(0)

            read = read1

            def close(self):
                self.closed = True
                if self._block is not None:
                    self._block.set()

        class DummyConn:
            sock = None
            def close(self):
                pass

        def run_case(chunks, block_evt=None, cancel_ireq=False):
            h = object.__new__(llm.Handler)
            h.wfile = io.BytesIO()
            h.connection = None
            h.close_connection = False
            h.server = type('_S', (), {'mgr': llm.Manager()})()
            from core import inference_queue as iq_mod
            ireq = iq_mod.InferenceRequest('r-bi', 'k1', '/v1/chat/completions', 'ds41', True)
            if cancel_ireq:
                threading.Timer(0.1, ireq.cancel_event.set).start()
            before = set(threading.enumerate())
            meta = h.pipe_stream(ScriptedResp(chunks, block_evt=block_evt), DummyConn(), True, stream=True, ireq=ireq, req_id='r-bi', model='ds41')
            exited = _wait_until(lambda: not [t for t in threading.enumerate() if t not in before and t.is_alive()], timeout=1.5)
            self.assertTrue(exited, 'reader thread leaked')
            return meta, h.wfile.getvalue()

        # 1. Normal SSE stream (comment + empty delta + real token + DONE)
        m_ok, raw_ok = run_case([
            b': keepalive\n\n',
            b'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n',
            b'data: {"choices":[{"delta":{"content":"hello"}}]}\n\n',
            b'data: [DONE]\n\n',
        ])
        self.assertEqual((m_ok['status'], m_ok['outcome']), (200, 'ok'))
        self.assertIsNotNone(m_ok['ttft_ms'])
        self.assertIn(b'"content":"hello"', raw_ok)

        # 2. SSE error event followed by [DONE] -> error takes precedence!
        m_err, _ = run_case([
            b'data: {"error":{"message":"slot boom"}}\n\n',
            b'data: [DONE]\n\n',
        ])
        self.assertEqual(m_err['outcome'], 'upstream_error')

        # 3. Truncated EOF without [DONE] -> stream_truncated + sanitized SSE error frame
        m_tr, raw_tr = run_case([
            b'data: {"choices":[{"delta":{"content":"partial"}}]}\n\n',
        ])
        self.assertEqual(m_tr['outcome'], 'stream_truncated')
        self.assertIn(b'eof_without_done', raw_tr)

        # 4. Blocked prefill read + cancel_event -> 499 + reader exits cleanly
        m_can, _ = run_case([], block_evt=threading.Event(), cancel_ireq=True)
        self.assertEqual((m_can['status'], m_can['outcome']), (499, 'client_cancelled'))

    def test_held_refuses_forward_when_session_epoch_changed_while_queued(self):
        mgr = llm.Manager()
        mgr.state = 'ready'
        mgr.tunnel_ok = True
        mgr._session_epoch = 10

        h = object.__new__(llm.Handler)
        h.command = 'POST'
        h.path = '/v1/chat/completions'
        h.headers = {}
        h.connection = None
        h.close_connection = False
        h.server = type('_S', (), {'mgr': mgr})()
        failed_calls = []
        h.fail = lambda code, msg, sse=False, obj=None, extra_headers=None: failed_calls.append((code, msg))

        def fake_acquire(ireq, **kw):
            # Simulate GPU stopped and restarted to a new epoch right as queue returns 'ok'
            with mgr.cond:
                mgr._session_epoch = 11
            return 'ok', 25.0

        with mock.patch.object(mgr.queue, 'acquire', side_effect=fake_acquire), \
                mock.patch.object(mgr.queue, 'release') as mock_rel, \
                mock.patch.object(h, 'forward') as mock_fwd:
            meta = h.held(b'{"model":"ds41","messages":[]}', key_id='k1', req_id='req-ep', model='ds41', use_queue=True)
        mock_fwd.assert_not_called()
        mock_rel.assert_called_once()
        self.assertEqual(meta['status'], 503)
        self.assertEqual(meta['reason'], 'vm_stopped_while_queued')
        self.assertEqual(failed_calls[0][0], 503)

    def test_pfetch_rejects_http_200_short_body_and_allows_missing_sha_and_partial(self):
        payload = (b'GGUF' + b'P' * ((1 << 20) - 4)) + (b'Q' * (1 << 20))
        helper = TestP1PfetchIntegrity()
        for bad_mode in ('http_200', 'short_body'):
            srv, port = helper._start_range_server(payload, mode=bad_mode)
            try:
                with tempfile.TemporaryDirectory() as td:
                    rc, out, _ = helper._run_pfetch(td, 'http://127.0.0.1:%d/f.gguf' % port, len(payload), chunk_mb=1)
                self.assertNotEqual(rc, 0, 'pfetch must fail on mode=%s, got rc=0 out=%s' % (bad_mode, out))
            finally:
                srv.shutdown()
                srv.server_close()

        # Legacy 1017 / no sha256 compatibility -> succeeds with exact bytes
        srv, port = helper._start_range_server(payload, mode='good')
        try:
            with tempfile.TemporaryDirectory() as td:
                rc, out, dest = helper._run_pfetch(td, 'http://127.0.0.1:%d/f.gguf' % port, len(payload), sha256=None, chunk_mb=1)
                self.assertEqual(rc, 0, out)
                with open(dest, 'rb') as f:
                    self.assertEqual(f.read(), payload)
        finally:
            srv.shutdown()
            srv.server_close()

        # Partial/sparse jobs skip full-file sha256 check
        from vm import pfetch as vm_pfetch
        self.assertFalse(vm_pfetch.should_verify_job_sha256({'src_off': 1024, 'dest_off': 1024, 'size': 4096, 'dest_size': 8192, 'sha256': 'a' * 64}))
        self.assertTrue(vm_pfetch.should_verify_job_sha256({'src_off': 0, 'dest_off': 0, 'size': 8192, 'dest_size': 8192, 'sha256': 'a' * 64}))

    def test_end_to_end_crash_pull_saves_durably_then_acks_gate_and_fsync_fail_blocks(self):
        with tempfile.TemporaryDirectory() as td:
            sec_dir = os.path.join(td, 'secrets')
            res_dir = os.path.join(td, 'res')
            host_state = os.path.join(td, 'host_state')
            os.makedirs(sec_dir, exist_ok=True)
            os.makedirs(res_dir, exist_ok=True)
            os.makedirs(host_state, exist_ok=True)
            master_key = 'sk-master-e2e-ack'
            with open(os.path.join(sec_dir, 'key'), 'w', encoding='utf-8') as f:
                f.write(master_key)
            host_key = os.path.join(host_state, 'key')
            with open(host_key, 'w', encoding='utf-8') as f:
                f.write(master_key)
            with open(os.path.join(res_dir, 'crash_report.json'), 'w', encoding='utf-8') as f:
                json.dump({
                    'crash_id': 11,
                    'at': '2026-12-27 11:00:00',
                    'boot_uptime_s': 900.0,
                    'classified_cause': 'oom_killer',
                    'server_log_tail': 'Authorization: Bearer sk-ds41-' + 'q' * 32,
                }, f)

            # First verify fsync OSError returns None and leaves no temp file
            with mock.patch.object(llm, 'STATE', host_state), \
                    mock.patch.object(llm, 'LOG', os.path.join(host_state, 'llm.log')), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm.os, 'fsync', side_effect=OSError('fsync error')):
                self.assertIsNone(llm.append_crash_report({'crash_id': 99, 'classified_cause': 'test'}))
            self.assertEqual([f for f in os.listdir(host_state) if f.endswith('.tmp')], [])

            listen_port = _free_port()
            ready_evt = threading.Event()
            stop_holder = {}

            def _run():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                stop_evt = asyncio.Event()
                stop_holder['loop'] = loop
                stop_holder['evt'] = stop_evt

                async def _srv():
                    with mock.patch.object(vm_gate, 'MASTER_KEY_FILE', os.path.join(sec_dir, 'key')), \
                            mock.patch.object(vm_gate, 'CLIENT_KEYS_FILE', os.path.join(sec_dir, 'client_keys.json')), \
                            mock.patch.object(vm_gate, 'ACTIVITY_FILE', os.path.join(res_dir, 'activity.json')), \
                            mock.patch.object(vm_gate, 'RES_DIR', res_dir), \
                            mock.patch.object(vm_gate, 'STATE', vm_gate.GateState()):
                        srv = await asyncio.start_server(vm_gate.handle, '127.0.0.1', listen_port)
                        ready_evt.set()
                        async with srv:
                            await stop_evt.wait()

                loop.run_until_complete(_srv())
                loop.close()

            t = threading.Thread(target=_run, daemon=True)
            t.start()
            self.assertTrue(ready_evt.wait(3.0))
            ack_file = os.path.join(res_dir, 'crash_report_acked')
            try:
                mgr = llm.Manager()
                mgr.state = 'ready'
                mgr.tunnel_ok = True
                mgr.port = listen_port
                notifs = []
                mgr.on_notify = lambda k, t, m: notifs.append((k, t, m))
                ckey = (1000.0, 11)
                mgr._fetching_crash_key = ckey
                with mock.patch.object(llm, 'STATE', host_state), \
                        mock.patch.object(llm, 'KEY_FILE', host_key), \
                        mock.patch.object(llm, 'LOG', os.path.join(host_state, 'llm.log')), \
                        mock.patch.object(llm, 'ECHO', [False]), \
                        mock.patch.dict(llm._cache, {}, clear=True):
                    mgr._pull_crash_report_async(listen_port, mgr._metrics_epoch, ckey)
                    self.assertTrue(_wait_until(lambda: os.path.isfile(ack_file) and len(notifs) >= 1, timeout=3.0))
                    saved_rows = llm.read_crash_reports(10)
                self.assertEqual(len(saved_rows), 1)
                self.assertEqual(saved_rows[0]['crash_id'], 11)
                self.assertNotIn('q' * 16, saved_rows[0].get('server_log_tail', ''))
                with open(ack_file, 'r', encoding='utf-8') as f:
                    self.assertEqual(f.read().strip(), '11')
            finally:
                stop_holder['loop'].call_soon_threadsafe(stop_holder['evt'].set)
                t.join(timeout=3.0)


# ==============================================================================
# Round-2 Audit Fixes: strict identity fail-closed, no unscoped stop fallback,
# unknown start preservation, and pfetch cross-origin Authorization stripping
# ==============================================================================
class TestP1Round2AuditFixes(unittest.TestCase):
    def test_exec_public_api_fail_closed_on_mismatched_or_list_error_identity(self):
        helper = TestP1PublicApiHeartbeatAndEpoch()
        # Case 1: local store has llm-ds41 -> r-known, cloud only has r-known, caller expects r-other-expected
        with tempfile.TemporaryDirectory() as td:
            store_file, counter_file = helper._write_fake_colab_pkg(
                td,
                store_seed={
                    'llm-ds41': {
                        'name': 'llm-ds41',
                        'endpoint': 'r-known',
                        'url': 'https://proxy.example/r-known',
                        'token': 'tok-old',
                        'token_expires_at': '2099-01-01T00:00:00+00:00',
                    }
                },
                exec_behavior='ok',
            )
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import core.colab_public_api as cpa\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                rc, out = g4_allocator.run_exec_public_api_subprocess(
                    sys.executable,
                    'llm-ds41',
                    'print("benign_dummy")',
                    exec_timeout=15,
                    proc_timeout=20,
                    expected_endpoint='r-other-expected',
                    expected_runtime_name='runtimes/r-other-expected',
                    allow_auth_retry=True,
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                counts = json.load(cf)
            with open(store_file, 'r', encoding='utf-8') as sf:
                store_after = json.load(sf)
            self.assertNotEqual(rc, 0, 'mismatched expected identity MUST fail closed, got rc=0 out=%r' % (out,))
            self.assertEqual(counts['exec_calls'], 0, 'MUST NOT execute on wrong runtime: counts=%r out=%r' % (counts, out))
            self.assertEqual(store_after['llm-ds41']['endpoint'], 'r-known', 'must not clobber existing local alias')

        # Case 2: list_assignments() raises error while local store is mismatched -> MUST fail closed (exec_calls == 0)
        with tempfile.TemporaryDirectory() as td:
            _, counter_file = helper._write_fake_colab_pkg(
                td,
                store_seed={
                    'llm-ds41': {
                        'name': 'llm-ds41',
                        'endpoint': 'r-known',
                        'url': 'https://proxy.example/r-known',
                        'token': 'tok-old',
                        'token_expires_at': '2099-01-01T00:00:00+00:00',
                    }
                },
                exec_behavior='ok',
            )
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import colab_cli.common as cc\n'
                    'import core.colab_public_api as cpa\n'
                    'cc.state.client.list_assignments = lambda: (_ for _ in ()).throw(RuntimeError("list_assignments api error"))\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                rc2, out2 = g4_allocator.run_exec_public_api_subprocess(
                    sys.executable,
                    'llm-ds41',
                    'print("benign_dummy")',
                    exec_timeout=15,
                    proc_timeout=20,
                    expected_endpoint='r-other-expected',
                    expected_runtime_name='runtimes/r-other-expected',
                    allow_auth_retry=True,
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                counts2 = json.load(cf)
            self.assertNotEqual(rc2, 0, 'list_assignments failure with mismatched store MUST fail closed: out=%r' % (out2,))
            self.assertEqual(counts2['exec_calls'], 0, 'MUST NOT execute when list_assignments failed: %r' % (counts2,))

    def test_stop_cloud_and_watchdog_never_fallback_to_unscoped_alias_stop(self):
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            sess = {
                'name': 'llm-ds41',
                't0': time.time() - 30 * 3600,
                'stages': {'allocated': 10.0},
                'endpoint': 'r-target-A',
                'runtime_name': 'runtimes/r-target-A',
                'balance_start': 500.0,
            }
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump(sess, f)

            fake_tunnel = type('_T', (), {'status': lambda self: {'mode': 'gateway', 'running': False}})()
            iso_ledger = ledger_mod.BillingLedger(td)
            legacy_stop_calls = []
            pub_stop_calls = []

            def fake_colab(args, timeout=120, input=None):
                if args and args[0] == 'stop':
                    legacy_stop_calls.append(list(args))
                return 0, ''

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, '_probe_target_session_state', return_value='alive'), \
                    mock.patch.object(llm, 'usage', return_value=(490.0, 9.0)), \
                    mock.patch.object(llm, 'vmx', return_value=(0, 'CLEANED')), \
                    mock.patch.object(llm, 'kill_rec'), \
                    mock.patch.object(llm, 'get_tunnel', return_value=fake_tunnel), \
                    mock.patch.object(llm, 'get_ledger', return_value=iso_ledger), \
                    mock.patch.object(llm, '_public_api_colab_py', return_value='fake-py'), \
                    mock.patch.object(g4_allocator, 'run_stop_session_subprocess', side_effect=lambda *a, **kw: (pub_stop_calls.append(kw), False)[1]), \
                    mock.patch.object(llm, 'colab', side_effect=fake_colab), \
                    mock.patch.object(llm.time, 'sleep'):
                still = llm.stop_cloud(dict(sess), 'manual down')
                self.assertTrue(still)
                self.assertEqual(legacy_stop_calls, [], 'stop_cloud MUST NOT call unscoped legacy colab stop -s NAME: %r' % (legacy_stop_calls,))
                self.assertEqual(len(pub_stop_calls), 3)
                self.assertTrue(all(c.get('endpoint') == 'r-target-A' and c.get('runtime_name') == 'runtimes/r-target-A' for c in pub_stop_calls))

                # watchdog() must also NEVER call unscoped legacy colab stop -s NAME
                pub_stop_calls.clear()
                llm.watchdog('llm-ds41', sess['t0'], sess['t0'] + 1.0)
                self.assertEqual(legacy_stop_calls, [], 'watchdog MUST NOT call unscoped legacy colab stop -s NAME: %r' % (legacy_stop_calls,))
                self.assertEqual(len(pub_stop_calls), 3)

    def test_run_stop_session_subprocess_strict_target_isolation_rt_only_and_ep_only(self):
        helper = TestP1PublicApiHeartbeatAndEpoch()
        # Local store alias llm-ds41 is bound to B (m-s-B / runtimes/r-B); we ask to stop A only!
        for case_name, rt_hint, ep_hint, want_ep, want_rt in (
            ('rt_only', 'runtimes/r-A', '', '', 'runtimes/r-A'),
            ('ep_only', '', 'm-s-A', 'm-s-A', None),
        ):
            with tempfile.TemporaryDirectory() as td:
                store_file, _ = helper._write_fake_colab_pkg(
                    td,
                    store_seed={
                        'llm-ds41': {
                            'name': 'llm-ds41',
                            'endpoint': 'm-s-B',
                            'runtime_name': 'runtimes/r-B',
                            'url': 'https://proxy.example/m-s-B',
                            'token': 'tok-B',
                        }
                    },
                )
                unassign_log = os.path.join(td, 'unassign.json')
                with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                    f.write((
                        'import json\n'
                        'import colab_cli.common as cc\n'
                        'import core.colab_public_api as cpa\n'
                        'LOGF = %r\n'
                        'def _unassign(ep="", runtime_name=None, url=None):\n'
                        '    with open(LOGF, "w", encoding="utf-8") as fh:\n'
                        '        json.dump({"ep": ep, "runtime_name": runtime_name, "url": url}, fh)\n'
                        'cc.state.client.unassign = _unassign\n'
                        'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                    ) % (unassign_log,))
                with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                    ok = g4_allocator.run_stop_session_subprocess(
                        sys.executable, 'llm-ds41', runtime_name=rt_hint, endpoint=ep_hint, timeout=20
                    )
                self.assertTrue(ok, case_name)
                with open(unassign_log, 'r', encoding='utf-8') as uf:
                    got = json.load(uf)
                with open(store_file, 'r', encoding='utf-8') as sf:
                    store_after = json.load(sf)
                self.assertEqual(got['ep'], want_ep, '%s borrowed wrong local endpoint: %r' % (case_name, got))
                self.assertEqual(got['runtime_name'], want_rt, '%s borrowed wrong local runtime_name: %r' % (case_name, got))
                self.assertFalse(got['url'], '%s must not pass unrelated local B url: %r' % (case_name, got))
                self.assertIn('llm-ds41', store_after, '%s must not remove unrelated local alias B' % case_name)
                self.assertEqual(store_after['llm-ds41']['endpoint'], 'm-s-B')

    def test_start_unknown_blocks_new_rent_and_run_start_preserves_existing_session(self):
        # Case A: NO session.json + probe unknown -> _start(new=True) MUST refuse new rent (never call _launch)
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            mgr = llm.Manager()
            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'probe_session_state', return_value='unknown'), \
                    mock.patch.object(mgr, '_launch') as mock_launch, \
                    mock.patch.object(mgr, '_await_ready', side_effect=AssertionError('must not await_ready on unknown')):
                with self.assertRaises(llm.StartError) as cm:
                    mgr._start(new=True)
                mock_launch.assert_not_called()
                self.assertTrue(getattr(cm.exception, 'preserve_existing', False), 'unknown StartError must set preserve_existing=True')

        # Case B: Existing allocated session.json + probe unknown -> _run_start MUST NOT invoke stop_cloud or mutate session.json
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            orig_sess = {
                'name': 'llm-ds41',
                't0': time.time() - 600,
                'stages': {'allocated': 10.0},
                'endpoint': 'r-healthy-running',
                'runtime_name': 'runtimes/r-healthy-running',
            }
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump(orig_sess, f)
            mgr = llm.Manager()
            mgr.state = 'starting'
            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'probe_session_state', return_value='unknown'), \
                    mock.patch.object(llm, 'stop_cloud') as mock_stop:
                mgr._run_start(attempt=1, new=True)
            mock_stop.assert_not_called()
            self.assertEqual(mgr.state, 'off')
            with open(sess_path, 'r', encoding='utf-8') as f:
                after_sess = json.load(f)
            self.assertFalse(after_sess.get('stopping'), 'existing healthy session must not be marked stopping on transient unknown probe')
            self.assertEqual(after_sess['endpoint'], 'r-healthy-running')

    def test_pfetch_strips_authorization_on_cross_origin_redirect_and_rejects_spoofed_hf_hosts(self):
        from vm import pfetch as vm_pfetch
        payload = b'0123456789ABCDEF' * 64  # 1024 bytes
        seen_a = []
        seen_b = []

        class ServerB(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen_b.append(dict(self.headers.items()))
                rng = self.headers.get('Range', '')
                s_str, e_str = rng[6:].split('-', 1)
                s, e = int(s_str), int(e_str)
                chunk = payload[s:e + 1]
                self.send_response(206)
                self.send_header('Content-Range', 'bytes %d-%d/%d' % (s, e, len(payload)))
                self.send_header('Content-Length', str(len(chunk)))
                self.end_headers()
                self.wfile.write(chunk)

        srv_b = socketserver.ThreadingTCPServer(('127.0.0.1', 0), ServerB)
        port_b = srv_b.server_address[1]
        threading.Thread(target=srv_b.serve_forever, daemon=True).start()

        class ServerA(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen_a.append(dict(self.headers.items()))
                self.send_response(302)
                self.send_header('Location', 'http://127.0.0.1:%d/blob' % port_b)
                self.send_header('Content-Length', '0')
                self.end_headers()

        srv_a = socketserver.ThreadingTCPServer(('127.0.0.1', 0), ServerA)
        port_a = srv_a.server_address[1]
        threading.Thread(target=srv_a.serve_forever, daemon=True).start()

        try:
            url_a = 'http://127.0.0.1:%d/start' % port_a
            with tempfile.TemporaryDirectory() as td:
                dest = os.path.join(td, 'out.bin')
                fd = os.open(dest, os.O_RDWR | os.O_CREAT | getattr(os, 'O_BINARY', 0), 0o644)
                try:
                    n = vm_pfetch.fetch_chunk_verified(
                        url_a, url_a, {'Authorization': 'Bearer DUMMY_ONLY'},
                        fd, threading.Lock(), 0, len(payload), 0, expected_total=len(payload), timeout=10,
                    )
                finally:
                    os.close(fd)
                self.assertEqual(n, len(payload))
                with open(dest, 'rb') as f:
                    self.assertEqual(f.read(), payload)
                self.assertEqual(len(seen_a), 1)
                self.assertEqual(len(seen_b), 1)
                self.assertEqual(seen_a[0].get('Authorization'), 'Bearer DUMMY_ONLY')
                self.assertIsNone(seen_b[0].get('Authorization'), 'cross-origin redirect B MUST NOT receive Authorization: %r' % (seen_b[0],))

                # resolve() with hdr file must also strip Authorization on cross-origin redirect A -> B
                seen_a.clear()
                seen_b.clear()
                hdr_file = os.path.join(td, 'hf_hdr')
                with open(hdr_file, 'w', encoding='utf-8') as f:
                    f.write('Authorization: Bearer DUMMY_ONLY\n')
                vm_pfetch.resolve(url_a, hdr_file)
                self.assertEqual(seen_a[0].get('Authorization'), 'Bearer DUMMY_ONLY')
                self.assertIsNone(seen_b[0].get('Authorization'), 'resolve() cross-origin redirect B MUST NOT receive Authorization: %r' % (seen_b[0],))

            # Spoofed HF hostnames & scheme/port mismatches MUST NOT receive Authorization
            for bad_target in (
                'https://evil-huggingface.co/file.gguf',
                'https://huggingface.co.attacker.example/file.gguf',
                'http://huggingface.co/file.gguf',
                'https://huggingface.co:8443/file.gguf',
                'https://cas-bridge.xethub.hf.co/signed?sig=abc',
            ):
                hdrs = vm_pfetch.headers_for_url(
                    'https://huggingface.co/org/repo/resolve/rev/f.gguf',
                    bad_target,
                    {'Authorization': 'Bearer DUMMY_ONLY', 'X-Custom': '1'},
                )
                self.assertNotIn('Authorization', hdrs, 'Authorization leaked to untrusted target %s: %r' % (bad_target, hdrs))
                self.assertEqual(hdrs.get('X-Custom'), '1')

            # Genuine trusted HF HTTPS:443 subdomain & exact same-origin still receive Authorization
            ok_hf = vm_pfetch.headers_for_url(
                'https://huggingface.co/org/repo/resolve/rev/f.gguf',
                'https://cdn-lfs.huggingface.co/repos/f.gguf',
                {'Authorization': 'Bearer DUMMY_ONLY'},
            )
            self.assertEqual(ok_hf.get('Authorization'), 'Bearer DUMMY_ONLY')
            ok_same = vm_pfetch.headers_for_url(
                'http://127.0.0.1:9999/a',
                'http://127.0.0.1:9999/b',
                {'Authorization': 'Bearer DUMMY_ONLY'},
            )
            self.assertEqual(ok_same.get('Authorization'), 'Bearer DUMMY_ONLY')
        finally:
            srv_a.shutdown()
            srv_a.server_close()
            srv_b.shutdown()
            srv_b.server_close()

    def test_stale_gen_never_overwrites_new_binding_and_blocks_raw_cli_transfers(self):
        helper = TestP1PublicApiHeartbeatAndEpoch()
        # 1. Old gen refresh for r-known MUST NOT overwrite local_s['llm-ds41'] already bound to r-gen2
        with tempfile.TemporaryDirectory() as td:
            store_file, _ = helper._write_fake_colab_pkg(
                td,
                store_seed={
                    'llm-ds41': {
                        'name': 'llm-ds41',
                        'endpoint': 'r-gen2',
                        'url': 'https://proxy.example/r-gen2',
                        'token': 'tok-gen2',
                    }
                },
            )
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                res = g4_allocator.run_list_runtimes_subprocess(
                    sys.executable,
                    session_name='llm-ds41',
                    timeout=20,
                    expected_endpoint='r-known',
                    expected_runtime_name='runtimes/r-known',
                    restore_if_missing=True,
                    refresh_token=True,
                )
            with open(store_file, 'r', encoding='utf-8') as sf:
                store_after = json.load(sf)
            self.assertTrue(res.get('ok'), res)
            self.assertTrue(res.get('identity_mismatch'), res)
            self.assertTrue(res.get('restore_error'), res)
            self.assertEqual(store_after['llm-ds41']['endpoint'], 'r-gen2', 'stale gen refresh MUST NOT clobber newer binding')

        # 2. Contradictory expected_endpoint vs expected_runtime_name MUST fail closed in exec
        with tempfile.TemporaryDirectory() as td:
            _, counter_file = helper._write_fake_colab_pkg(td, store_seed=None, exec_behavior='ok')
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import core.colab_public_api as cpa\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                rc, out = g4_allocator.run_exec_public_api_subprocess(
                    sys.executable,
                    'llm-ds41',
                    'print("should_not_run")',
                    exec_timeout=15,
                    proc_timeout=20,
                    expected_endpoint='r-known',
                    expected_runtime_name='runtimes/r-different',
                    allow_auth_retry=True,
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                counts = json.load(cf)
            self.assertNotEqual(rc, 0, out)
            self.assertEqual(counts['exec_calls'], 0, 'contradictory expected identity must fail closed')

        # 3. _ensure_public_api_target_binding fail-closed blocks _spawn_tunnel & cache upload/download
        mgr = llm.Manager()
        mgr.sess = {'name': 'llm-ds41', 'endpoint': 'r-A', 'runtime_name': 'runtimes/r-A'}
        with mock.patch.object(llm, '_public_api_colab_py', return_value='fake-py'), \
                mock.patch.object(llm, '_refresh_public_api_session_token', return_value={'ok': True, 'cloud_alive': True, 'identity_mismatch': True, 'restore_error': 'mismatch'}), \
                mock.patch.object(llm, 'harden_ssh_key_permissions'), \
                mock.patch.object(llm.subprocess, 'Popen') as mock_popen, \
                mock.patch.object(llm, 'colab') as mock_colab:
            ok_b, reason_b = llm._ensure_public_api_target_binding(mgr.sess)
            self.assertFalse(ok_b)
            self.assertIn('different runtime', reason_b)
            with self.assertRaises(llm.StartError):
                mgr._spawn_tunnel(dict(mgr.sess))
            mock_popen.assert_not_called()
            mock_colab.assert_not_called()

    def test_stop_legacy_rt_only_fails_closed_and_boot_failure_still_triggers_stop(self):
        helper = TestP1PublicApiHeartbeatAndEpoch()
        # 1. Legacy client (unassign accepts only endpoint) + rt_only + stale local alias B -> fails closed, 0 unassigns
        with tempfile.TemporaryDirectory() as td:
            store_file, _ = helper._write_fake_colab_pkg(
                td,
                store_seed={
                    'llm-ds41': {
                        'name': 'llm-ds41',
                        'endpoint': 'm-s-B',
                        'runtime_name': 'runtimes/r-B',
                        'url': 'https://proxy.example/m-s-B',
                        'token': 'tok-B',
                    }
                },
            )
            unassign_log = os.path.join(td, 'legacy_unassign.json')
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write((
                    'import json\n'
                    'import colab_cli.common as cc\n'
                    'import core.colab_public_api as cpa\n'
                    'LOGF = %r\n'
                    'def _legacy_unassign(ep):\n'
                    '    with open(LOGF, "w", encoding="utf-8") as fh: json.dump({"ep": ep}, fh)\n'
                    'cc.state.client.unassign = _legacy_unassign\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, False)\n'
                ) % (unassign_log,))
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                ok = g4_allocator.run_stop_session_subprocess(
                    sys.executable, 'llm-ds41', runtime_name='runtimes/r-A', endpoint='', timeout=20
                )
            self.assertFalse(ok, 'rt-only stop on legacy client with stale alias B MUST fail closed')
            self.assertFalse(os.path.exists(unassign_log), 'legacy client MUST NOT unassign stale alias B')
            with open(store_file, 'r', encoding='utf-8') as sf:
                self.assertEqual(json.load(sf)['llm-ds41']['endpoint'], 'm-s-B')

        # 2. Normal boot failure (preserve_existing=False) in _run_start MUST still call _stop('start failed')
        mgr = llm.Manager()
        mgr.state = 'starting'
        with mock.patch.object(mgr, '_start', side_effect=llm.StartError('boot failed on VM')), \
                mock.patch.object(mgr, '_stop') as mock_mgr_stop:
            mgr._run_start(attempt=1, new=True)
        mock_mgr_stop.assert_called_once_with('start failed')

    def test_pfetch_same_origin_keeps_auth_and_signed_cdn_e2e_sha256_and_partial_range(self):
        from vm import pfetch as vm_pfetch
        payload = (b'GGUF' + b'M' * 508) + (b'N' * 512)  # 1024 bytes
        good_sha = hashlib.sha256(payload).hexdigest()
        cdn_seen = []
        same_seen = []

        class SignedCdnServer(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                cdn_seen.append((self.path, self.headers.get('Authorization')))
                if 'sig=valid_signed_token' not in self.path:
                    self.send_response(403)
                    self.end_headers()
                    return
                if self.headers.get('Authorization') is not None:
                    # Simulate signed CDN rejecting leaked Bearer Authorization!
                    self.send_response(400)
                    self.end_headers()
                    return
                rng = self.headers.get('Range', '')
                s_str, e_str = rng[6:].split('-', 1)
                s, e = int(s_str), int(e_str)
                chunk = payload[s:e + 1]
                self.send_response(206)
                self.send_header('Content-Range', 'bytes %d-%d/%d' % (s, e, len(payload)))
                self.send_header('Content-Length', str(len(chunk)))
                self.end_headers()
                self.wfile.write(chunk)

        srv_cdn = socketserver.ThreadingTCPServer(('127.0.0.1', 0), SignedCdnServer)
        port_cdn = srv_cdn.server_address[1]
        threading.Thread(target=srv_cdn.serve_forever, daemon=True).start()

        class OriginServer(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == '/same-start':
                    same_seen.append(('start', self.headers.get('Authorization')))
                    self.send_response(302)
                    self.send_header('Location', '/same-final')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                if self.path == '/same-final':
                    same_seen.append(('final', self.headers.get('Authorization')))
                    rng = self.headers.get('Range', '')
                    s_str, e_str = rng[6:].split('-', 1)
                    s, e = int(s_str), int(e_str)
                    chunk = payload[s:e + 1]
                    self.send_response(206)
                    self.send_header('Content-Range', 'bytes %d-%d/%d' % (s, e, len(payload)))
                    self.send_header('Content-Length', str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                    return
                # /hf-start requires Bearer DUMMY_ONLY and redirects cross-origin to SignedCdnServer
                if self.headers.get('Authorization') != 'Bearer DUMMY_ONLY':
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header('Location', 'http://127.0.0.1:%d/signed.gguf?sig=valid_signed_token' % port_cdn)
                self.send_header('Content-Length', '0')
                self.end_headers()

        srv_orig = socketserver.ThreadingTCPServer(('127.0.0.1', 0), OriginServer)
        port_orig = srv_orig.server_address[1]
        threading.Thread(target=srv_orig.serve_forever, daemon=True).start()

        try:
            with tempfile.TemporaryDirectory() as td:
                # 1. Same-origin redirect preserves Authorization
                dest_same = os.path.join(td, 'same.bin')
                fd = os.open(dest_same, os.O_RDWR | os.O_CREAT | getattr(os, 'O_BINARY', 0), 0o644)
                try:
                    u_same = 'http://127.0.0.1:%d/same-start' % port_orig
                    n = vm_pfetch.fetch_chunk_verified(
                        u_same, u_same, {'Authorization': 'Bearer DUMMY_ONLY'},
                        fd, threading.Lock(), 0, len(payload), 0, expected_total=len(payload), timeout=10,
                    )
                finally:
                    os.close(fd)
                self.assertEqual(n, len(payload))
                self.assertEqual(same_seen, [('start', 'Bearer DUMMY_ONLY'), ('final', 'Bearer DUMMY_ONLY')])

                # 2. Full pfetch.py subprocess E2E: auth on origin -> 302 to signed CDN (strips auth!) + SHA256 verify
                hdr_file = os.path.join(td, 'dummy_hdr')
                with open(hdr_file, 'w', encoding='utf-8') as f:
                    f.write('Authorization: Bearer DUMMY_ONLY\n')
                dest_full = os.path.join(td, 'full.gguf')
                jobs_full = os.path.join(td, 'jobs_full.json')
                with open(jobs_full, 'w', encoding='utf-8') as f:
                    json.dump([{
                        'url': 'http://127.0.0.1:%d/hf-start' % port_orig,
                        'hdr': hdr_file,
                        'dest': dest_full,
                        'dest_size': len(payload),
                        'src_off': 0,
                        'dest_off': 0,
                        'size': len(payload),
                        'sha256': good_sha,
                    }], f)
                p1 = subprocess.run(
                    [sys.executable, os.path.join(ROOT, 'vm', 'pfetch.py'), jobs_full, '--workers', '2', '--chunk-mb', '1'],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
                with open(dest_full, 'rb') as f:
                    self.assertEqual(f.read(), payload)
                self.assertTrue(cdn_seen and all(auth is None for _, auth in cdn_seen), cdn_seen)

                # 3. Partial range job (src_off=256, dest_off=256, size=512, dest_size=1024) via signed CDN redirect
                dest_part = os.path.join(td, 'part.gguf')
                jobs_part = os.path.join(td, 'jobs_part.json')
                with open(jobs_part, 'w', encoding='utf-8') as f:
                    json.dump([{
                        'url': 'http://127.0.0.1:%d/hf-start' % port_orig,
                        'hdr': hdr_file,
                        'dest': dest_part,
                        'dest_size': len(payload),
                        'src_off': 256,
                        'dest_off': 256,
                        'size': 512,
                    }], f)
                p2 = subprocess.run(
                    [sys.executable, os.path.join(ROOT, 'vm', 'pfetch.py'), jobs_part, '--workers', '2', '--chunk-mb', '1'],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
                with open(dest_part, 'rb') as f:
                    raw_part = f.read()
                self.assertEqual(len(raw_part), len(payload))
                self.assertEqual(raw_part[256:768], payload[256:768])
        finally:
            srv_orig.shutdown()
            srv_orig.server_close()
            srv_cdn.shutdown()
            srv_cdn.server_close()

    def test_exec_runtime_name_only_resolves_opaque_ms_endpoint_and_rejects_mismatch(self):
        helper = TestP1PublicApiHeartbeatAndEpoch()
        # Cloud runtime has name="runtimes/r-opaque" with connectionInfo endpoint="m-s-opaque99"
        # Case A: pruned local store -> runtime_name-only restores m-s-opaque99 & executes cleanly
        with tempfile.TemporaryDirectory() as td:
            _, counter_file = helper._write_fake_colab_pkg(td, store_seed=None, exec_behavior='ok')
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import colab_cli.common as cc\n'
                    'import core.colab_public_api as cpa\n'
                    'cc.state.client.list_assignments = lambda: [cc._Assign(ep="m-s-opaque99", rt="runtimes/r-opaque")]\n'
                    'cc.state.client.get_runtime = lambda n: cc._Assign(ep="m-s-opaque99", rt="runtimes/r-opaque", tok="fresh", ttl=3600)\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                rc, out = g4_allocator.run_exec_public_api_subprocess(
                    sys.executable, 'llm-ds41', 'print("ok_opaque")',
                    exec_timeout=15, proc_timeout=20,
                    expected_endpoint='', expected_runtime_name='runtimes/r-opaque',
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                counts = json.load(cf)
            self.assertEqual(rc, 0, out)
            self.assertIn('EXEC_OK:print("ok_opaque")', out)
            self.assertEqual(counts['exec_calls'], 1)

        # Case B: local alias points to m-s-WRONG while runtime_name="runtimes/r-opaque" -> fails closed, 0 execs
        with tempfile.TemporaryDirectory() as td:
            _, counter_file = helper._write_fake_colab_pkg(
                td,
                store_seed={'llm-ds41': {'name': 'llm-ds41', 'endpoint': 'm-s-WRONG', 'url': 'https://p.example/m-s-WRONG', 'token': 'tok'}},
                exec_behavior='ok',
            )
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import colab_cli.common as cc\n'
                    'import core.colab_public_api as cpa\n'
                    'cc.state.client.list_assignments = lambda: [cc._Assign(ep="m-s-opaque99", rt="runtimes/r-opaque")]\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                rc2, out2 = g4_allocator.run_exec_public_api_subprocess(
                    sys.executable, 'llm-ds41', 'print("must_not_run")',
                    exec_timeout=15, proc_timeout=20,
                    expected_endpoint='', expected_runtime_name='runtimes/r-opaque',
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                counts2 = json.load(cf)
            self.assertNotEqual(rc2, 0, out2)
            self.assertEqual(counts2['exec_calls'], 0)


# ==============================================================================
# Round-3 Audit Fixes: TOCTOU CAS store commit/remove, adopt transient binding
# preservation & monitor non-stopping safety, deterministic pre-OOM persistence
# ==============================================================================
class TestP1Round3AuditFixes(unittest.TestCase):
    def test_cas_race_old_gen_list_exec_stop_never_clobbers_or_deletes_new_binding_B(self):
        helper = TestP1PublicApiHeartbeatAndEpoch()

        # 1. Exact repro: run_list_runtimes_subprocess with slow get_runtime() during which B takes over llm-ds41!
        with tempfile.TemporaryDirectory() as td:
            store_file, _ = helper._write_fake_colab_pkg(
                td,
                store_seed={
                    'llm-ds41': {
                        'name': 'llm-ds41',
                        'endpoint': 'r-known',
                        'url': 'https://proxy.example/r-known',
                        'token': 'tok-A',
                    }
                },
            )
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import colab_cli.common as cc\n'
                    'from colab_cli.state import SessionState\n'
                    'import core.colab_public_api as cpa\n'
                    'old_get = cc._Client.get_runtime\n'
                    'def swap_binding(self, n):\n'
                    '    new_s = SessionState(name="llm-ds41", endpoint="new-runtime-B", url="https://proxy.example/new-b", token="dummyB")\n'
                    '    cc.state.store.add(new_s)\n'
                    '    return old_get(self, n)\n'
                    'cc._Client.get_runtime = swap_binding\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                res = g4_allocator.run_list_runtimes_subprocess(
                    sys.executable,
                    session_name='llm-ds41',
                    timeout=20,
                    expected_endpoint='r-known',
                    expected_runtime_name='runtimes/r-known',
                    restore_if_missing=True,
                    refresh_token=True,
                )
            with open(store_file, 'r', encoding='utf-8') as sf:
                store_after = json.load(sf)
            self.assertTrue(res.get('ok'), res)
            self.assertTrue(res.get('cloud_alive'), res)
            self.assertTrue(res.get('identity_mismatch'), 'mid-flight swap to B must flag identity_mismatch: %r' % (res,))
            self.assertEqual(store_after['llm-ds41']['endpoint'], 'new-runtime-B', 'old gen A MUST NOT overwrite new binding B: %r' % (store_after,))
            self.assertEqual(store_after['llm-ds41']['token'], 'dummyB')

        # 2. run_exec_public_api_subprocess: B takes over during slow get_runtime() -> MUST NOT clobber B and MUST NOT exec!
        with tempfile.TemporaryDirectory() as td:
            store_file, counter_file = helper._write_fake_colab_pkg(
                td,
                store_seed={
                    'llm-ds41': {
                        'name': 'llm-ds41',
                        'endpoint': 'r-known',
                        'url': 'https://proxy.example/r-known',
                        'token': 'tok-A',
                        'token_expires_at': '2000-01-01T00:00:00+00:00',  # expired -> triggers refresh
                    }
                },
                exec_behavior='ok',
            )
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import colab_cli.common as cc\n'
                    'from colab_cli.state import SessionState\n'
                    'import core.colab_public_api as cpa\n'
                    'old_get = cc._Client.get_runtime\n'
                    'def swap_binding(self, n):\n'
                    '    new_s = SessionState(name="llm-ds41", endpoint="new-runtime-B", url="https://proxy.example/new-b", token="dummyB")\n'
                    '    cc.state.store.add(new_s)\n'
                    '    return old_get(self, n)\n'
                    'cc._Client.get_runtime = swap_binding\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                rc_ex, out_ex = g4_allocator.run_exec_public_api_subprocess(
                    sys.executable,
                    'llm-ds41',
                    'print("must_not_run_on_B")',
                    exec_timeout=15,
                    proc_timeout=20,
                    expected_endpoint='r-known',
                    expected_runtime_name='runtimes/r-known',
                    allow_auth_retry=True,
                )
            with open(counter_file, 'r', encoding='utf-8') as cf:
                counts_ex = json.load(cf)
            with open(store_file, 'r', encoding='utf-8') as sf:
                store_ex = json.load(sf)
            self.assertNotEqual(rc_ex, 0, 'mid-flight swap to B must abort exec: %r' % (out_ex,))
            self.assertEqual(counts_ex['exec_calls'], 0, 'MUST NOT exec after mid-flight swap to B')
            self.assertEqual(store_ex['llm-ds41']['endpoint'], 'new-runtime-B', 'run_exec refresh MUST NOT overwrite B')

        # 3. run_stop_session_subprocess: B takes over during slow unassign(A) -> MUST NOT delete new B from store!
        with tempfile.TemporaryDirectory() as td:
            store_file, _ = helper._write_fake_colab_pkg(
                td,
                store_seed={
                    'llm-ds41': {
                        'name': 'llm-ds41',
                        'endpoint': 'r-known',
                        'url': 'https://proxy.example/r-known',
                        'token': 'tok-A',
                    }
                },
            )
            with open(os.path.join(td, 'sitecustomize.py'), 'w', encoding='utf-8') as f:
                f.write(
                    'import colab_cli.common as cc\n'
                    'from colab_cli.state import SessionState\n'
                    'import core.colab_public_api as cpa\n'
                    'def swap_during_unassign(ep="", runtime_name=None, url=None):\n'
                    '    new_s = SessionState(name="llm-ds41", endpoint="new-runtime-B", url="https://proxy.example/new-b", token="dummyB")\n'
                    '    cc.state.store.add(new_s)\n'
                    'cc.state.client.unassign = swap_during_unassign\n'
                    'cpa.wrap_state_for_public_api = lambda st, require_public_api=False: (st.client, True)\n'
                )
            with mock.patch.dict(os.environ, helper._sub_env(td), clear=False):
                ok_st = g4_allocator.run_stop_session_subprocess(
                    sys.executable, 'llm-ds41', runtime_name='runtimes/r-known', endpoint='r-known', timeout=20
                )
            with open(store_file, 'r', encoding='utf-8') as sf:
                store_st = json.load(sf)
            self.assertTrue(ok_st)
            self.assertIn('llm-ds41', store_st, 'stop(A) MUST NOT remove new binding B created during unassign(A)')
            self.assertEqual(store_st['llm-ds41']['endpoint'], 'new-runtime-B')

    def test_adopt_existing_g4_transient_binding_error_preserves_instance_and_no_stop(self):
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            existing_sess = {
                'name': 'llm-ds41',
                't0': time.time() - 900,
                'stages': {'allocated': 10.0, 'boot_started': 25.0},
                'endpoint': 'r-target-A',
                'runtime_name': 'runtimes/r-target-A',
                'watchdog': {'pid': os.getpid(), 'start': '?'},
            }
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump(existing_sess, f)

            mgr = llm.Manager()
            mgr.state = 'starting'
            mgr.attempt = 1
            mgr._start_source = 'adopt'
            notifs = []

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'probe_session_state', return_value='alive'), \
                    mock.patch.object(llm, 'alive', return_value=True), \
                    mock.patch.object(llm, 'me', return_value={'pid': os.getpid(), 'start': '?'}), \
                    mock.patch.object(llm, 'harden_ssh_key_permissions'), \
                    mock.patch.object(llm, '_ensure_public_api_target_binding', return_value=(False, 'transient list network error')), \
                    mock.patch.object(mgr, '_await_ready', side_effect=lambda s, adopted: mgr._spawn_tunnel(s)), \
                    mock.patch.object(mgr, '_stop') as mock_stop, \
                    mock.patch.object(mgr, '_emit_notify', side_effect=lambda *a: notifs.append(a)):
                mgr._run_start(1, False)

            mock_stop.assert_not_called()
            self.assertEqual(mgr.state, 'off', 'must transition to off (not stopping) preserving existing G4')
            with open(sess_path, 'r', encoding='utf-8') as f:
                after = json.load(f)
            self.assertFalse(after.get('stopping'), 'existing adopted G4 must not be marked stopping on transient error')
            self.assertEqual(after['endpoint'], 'r-target-A')

    def test_real_colab_cli_081_state_store_cas_update_and_remove_if_present(self):
        colab_py = g4_allocator.find_colab_python()
        if not colab_py or not os.path.isfile(colab_py):
            self.skipTest('google-colab-cli python not installed on this host')
        with tempfile.TemporaryDirectory() as td:
            sessions_file = os.path.join(td, 'sessions.json')
            script = (
                'import datetime, json, sys\n'
                'sys.path.insert(0, %r)\n'
                'from colab_cli.state import StateStore, SessionState\n'
                'from core.allocator import _cas_store_update, _cas_store_remove\n'
                'st = StateStore(%r)\n'
                'exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=3600)\n'
                'sA = SessionState(name="llm-ds41", token="tokA1", url="https://p.example/a", endpoint="r-A", token_expires_at=exp, variant="GPU", accelerator="G4", machine_shape="STANDARD")\n'
                'ok1, st1, _ = _cas_store_update(st, "llm-ds41", sA, expected_endpoints=["r-A"], expected_runtime_name="runtimes/r-A", allow_create=True)\n'
                'assert ok1 and st1 == "created", (ok1, st1)\n'
                'def _upd(cur): cur.token = "tokA2"\n'
                'ok2, st2, _ = _cas_store_update(st, "llm-ds41", sA, expected_endpoints=["r-A"], expected_runtime_name="runtimes/r-A", allow_create=False, apply_existing_fn=_upd)\n'
                'assert ok2 and st2 == "updated" and st.get("llm-ds41").token == "tokA2", (ok2, st2)\n'
                'sB = SessionState(name="llm-ds41", token="tokB1", url="https://p.example/b", endpoint="r-B", token_expires_at=exp, variant="GPU", accelerator="G4", machine_shape="STANDARD")\n'
                'st.add(sB)\n'
                'ok3, st3, _ = _cas_store_update(st, "llm-ds41", sA, expected_endpoints=["r-A"], expected_runtime_name="runtimes/r-A", allow_create=True, apply_existing_fn=_upd)\n'
                'assert (not ok3) and st3 == "mismatch" and st.get("llm-ds41").endpoint == "r-B" and st.get("llm-ds41").token == "tokB1", (ok3, st3)\n'
                'ok4, st4, _ = _cas_store_remove(st, "llm-ds41", expected_endpoints=["r-A"], expected_runtime_name="runtimes/r-A")\n'
                'assert (not ok4) and st4 == "mismatch" and st.get("llm-ds41").endpoint == "r-B", (ok4, st4)\n'
                'ok5, st5, _ = _cas_store_remove(st, "llm-ds41", expected_endpoints=["r-B"], expected_runtime_name="runtimes/r-B")\n'
                'assert ok5 and st5 == "removed" and st.get("llm-ds41") is None, (ok5, st5)\n'
                'print("REAL_STATESTORE_CAS_OK", flush=True)\n'
            ) % (ROOT, sessions_file)
            env = dict(os.environ, HOME=td, USERPROFILE=td, XDG_CONFIG_HOME=td, PYTHONUTF8='1')
            p = subprocess.run([colab_py, '-u', '-c', script], capture_output=True, text=True, timeout=20, env=env)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn('REAL_STATESTORE_CAS_OK', p.stdout)

    def test_real_await_ready_adopt_gentle_retry_recovery_and_confirmed_stop_loss(self):
        class FakeTunnelProc:
            pid = 99991
            stderr = io.BytesIO(b'')
            def poll(self):
                return None

        # Case A: adopt hits 1 transient binding error then recovers -> READY, _stop NOT called
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump({
                    'name': 'llm-ds41', 't0': time.time() - 300,
                    'stages': {'allocated': 5.0, 'boot_started': 15.0},
                    'endpoint': 'r-adopt-ok', 'runtime_name': 'runtimes/r-adopt-ok',
                    'watchdog': {'pid': os.getpid(), 'start': '?'},
                }, f)
            mgr = llm.Manager()
            mgr.state = 'starting'
            mgr.attempt = 1
            mgr._start_source = 'adopt'
            bind_seq = [(False, 'transient list network error'), (True, '')]
            with contextlib.ExitStack() as stack:
                for p in (
                    mock.patch.object(llm, 'STATE', td),
                    mock.patch.object(llm, 'SESSION', sess_path),
                    mock.patch.object(llm, 'LOG', log_path),
                    mock.patch.object(llm, 'ECHO', [False]),
                    mock.patch.object(llm, 'HEALTH_S', 0.01),
                    mock.patch.object(llm, 'POLL_S', 0.01),
                    mock.patch.object(llm, 'probe_session_state', return_value='alive'),
                    mock.patch.object(llm, 'alive', return_value=True),
                    mock.patch.object(llm, 'me', return_value={'pid': os.getpid(), 'start': '?'}),
                    mock.patch.object(llm, 'harden_ssh_key_permissions'),
                    mock.patch.object(llm, 'kill_rec'),
                    mock.patch.object(llm, 'pick_port', return_value=19992),
                    mock.patch.object(llm, 'ssh_cmd', return_value=['ssh-fake']),
                    mock.patch.object(llm.subprocess, 'Popen', return_value=FakeTunnelProc()),
                    mock.patch.object(llm, 'proc_start', return_value='?'),
                    mock.patch.object(llm, 'vm_timeline', return_value=(0, '1s 12:00:00 boot start\n5s 12:00:05 gate open 18080\n')),
                    mock.patch.object(llm, 'tunnel_health', return_value=True),
                    mock.patch.object(llm, '_ensure_public_api_target_binding', side_effect=lambda *a, **kw: bind_seq.pop(0) if bind_seq else (True, '')),
                    mock.patch.object(mgr, '_maybe_save_build_cache'),
                    mock.patch.object(mgr, '_emit_notify'),
                ):
                    stack.enter_context(p)
                mock_stop = stack.enter_context(mock.patch.object(mgr, '_stop'))
                mgr._run_start(1, False)
            mock_stop.assert_not_called()
            self.assertEqual(mgr.state, 'ready')

        # Case B: persistent transient binding failure across all 5 retries on adopt -> preserves G4 (no _stop)
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump({
                    'name': 'llm-ds41', 't0': time.time() - 300,
                    'stages': {'allocated': 5.0, 'boot_started': 15.0},
                    'endpoint': 'r-adopt-keep', 'runtime_name': 'runtimes/r-adopt-keep',
                    'watchdog': {'pid': os.getpid(), 'start': '?'},
                }, f)
            mgr = llm.Manager()
            mgr.state = 'starting'
            mgr.attempt = 1
            mgr._start_source = 'adopt'
            bind_tries = []
            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'HEALTH_S', 0.01), \
                    mock.patch.object(llm, 'POLL_S', 60.0), \
                    mock.patch.object(llm, 'probe_session_state', return_value='alive'), \
                    mock.patch.object(llm, 'alive', return_value=True), \
                    mock.patch.object(llm, 'me', return_value={'pid': os.getpid(), 'start': '?'}), \
                    mock.patch.object(llm, 'harden_ssh_key_permissions'), \
                    mock.patch.object(llm, 'kill_rec'), \
                    mock.patch.object(llm, 'vm_timeline', return_value=(0, '1s 12:00:00 boot start\n')), \
                    mock.patch.object(llm, '_ensure_public_api_target_binding', side_effect=lambda *a, **kw: (bind_tries.append(1), (False, 'transient list network error'))[1]), \
                    mock.patch.object(mgr, '_stop') as mock_stop, \
                    mock.patch.object(mgr, '_emit_notify'):
                mgr._run_start(1, False)
            self.assertEqual(len(bind_tries), 5, 'should retry gently 5 times before giving up')
            mock_stop.assert_not_called()
            self.assertEqual(mgr.state, 'off')
            with open(sess_path, 'r', encoding='utf-8') as f:
                self.assertFalse(json.load(f).get('stopping'))

        # Case C: confirmed VM boot FAILED on adopt -> MUST still trigger _stop('start failed') stop-loss!
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            with open(sess_path, 'w', encoding='utf-8') as f:
                json.dump({
                    'name': 'llm-ds41', 't0': time.time() - 300,
                    'stages': {'allocated': 5.0, 'boot_started': 15.0},
                    'endpoint': 'r-adopt-badboot', 'runtime_name': 'runtimes/r-adopt-badboot',
                    'watchdog': {'pid': os.getpid(), 'start': '?'},
                }, f)
            mgr = llm.Manager()
            mgr.state = 'starting'
            mgr.attempt = 1
            mgr._start_source = 'adopt'
            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'SESSION', sess_path), \
                    mock.patch.object(llm, 'LOG', log_path), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'HEALTH_S', 0.01), \
                    mock.patch.object(llm, 'POLL_S', 0.01), \
                    mock.patch.object(llm, 'probe_session_state', return_value='alive'), \
                    mock.patch.object(llm, 'alive', return_value=True), \
                    mock.patch.object(llm, 'me', return_value={'pid': os.getpid(), 'start': '?'}), \
                    mock.patch.object(llm, 'kill_rec'), \
                    mock.patch.object(llm, 'vm_timeline', return_value=(0, '1s 12:00:00 boot start\n10s 12:00:10 backbone FAILED\n')), \
                    mock.patch.object(mgr, '_spawn_tunnel'), \
                    mock.patch.object(mgr, '_stop') as mock_stop, \
                    mock.patch.object(mgr, '_emit_notify'):
                mgr._run_start(1, False)
            mock_stop.assert_called_once_with('start failed')

        # Case D: monitor() with preserved non-stopping session.json gently calls adopt() (NOT request_stop),
        # while stopping=True retries request_stop and hard-cap (t0 + MAX_HOURS) enforces stop-loss immediately.
        with tempfile.TemporaryDirectory() as td:
            sess_path = os.path.join(td, 'session.json')
            log_path = os.path.join(td, 'llm.log')
            for label, payload, expect_adopt, expect_stop_prefix in (
                ('preserved', {'name': 'llm-ds41', 't0': time.time() - 300, 'endpoint': 'r-keep'}, True, None),
                ('stopping', {'name': 'llm-ds41', 't0': time.time() - 300, 'endpoint': 'r-stop', 'stopping': True, 'stop_attempts': 0}, False, 'retrying the stop'),
                ('hard_cap', {'name': 'llm-ds41', 't0': time.time() - 30 * 3600, 'endpoint': 'r-cap'}, False, 'hard stop'),
            ):
                with open(sess_path, 'w', encoding='utf-8') as f:
                    json.dump(payload, f)
                mgr = llm.Manager()
                mgr.state = 'off'
                mgr.last_retry = 0.0
                ticks = [0]

                def _one_tick(_s):
                    ticks[0] += 1
                    if ticks[0] > 1:
                        raise StopIteration()

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(llm, 'STATE', td))
                    stack.enter_context(mock.patch.object(llm, 'SESSION', sess_path))
                    stack.enter_context(mock.patch.object(llm, 'LOG', log_path))
                    stack.enter_context(mock.patch.object(llm, 'ECHO', [False]))
                    stack.enter_context(mock.patch.object(llm, 'prune_all_logs'))
                    stack.enter_context(mock.patch.object(llm.time, 'sleep', side_effect=_one_tick))
                    m_adopt = stack.enter_context(mock.patch.object(mgr, 'adopt'))
                    m_req_stop = stack.enter_context(mock.patch.object(mgr, 'request_stop'))
                    with self.assertRaises(StopIteration):
                        mgr.monitor()
                if expect_adopt:
                    m_adopt.assert_called_once()
                    m_req_stop.assert_not_called()
                else:
                    m_adopt.assert_not_called()
                    m_req_stop.assert_called_once()
                    self.assertIn(expect_stop_prefix, m_req_stop.call_args[0][0], label)

    def test_pre_oom_snapshot_failure_resets_flag_and_success_is_deterministic_before_idle(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = llm.Manager()
            mgr.state = 'ready'
            mgr.tunnel_ok = True
            mgr.port = 19996
            mgr.sess = {'name': 'llm-ds41', 't0': time.time() - 600.0, 'stages': {'allocated': 5.0}}

            def crit_metrics(port, timeout=2.0):
                return {
                    'cpu': {
                        'util_pct': 15.0, 'mem_used_gib': 176.2, 'mem_total_gib': 176.9,
                        'mem_avail_gib': 0.70, 'shmem_gib': 166.7, 'mlocked_gib': 0.0,
                    },
                    'slots': None,
                    'ts': time.time(),
                }

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'LOG', os.path.join(td, 'llm.log')), \
                    mock.patch.object(llm, 'ECHO', [False]), \
                    mock.patch.object(llm, 'fetch_vm_metrics', side_effect=crit_metrics):
                # 1. fsync failure -> flag resets cleanly (does NOT mask failure!)
                with mock.patch.object(llm.os, 'fsync', side_effect=OSError('disk busy')):
                    mgr._poll_vm_metrics_async()
                    self.assertTrue(_wait_until(lambda: not mgr._metrics_polling, timeout=3.0))
                self.assertFalse(mgr._saved_low_ram_snapshot)
                self.assertEqual(llm.read_crash_reports(10), [])

                # 2. Next critical window succeeds -> snapshot is ALREADY on disk the instant _metrics_polling turns False
                mgr._last_crit_ram_warn_ts = 0.0
                mgr._poll_vm_metrics_async()
                self.assertTrue(_wait_until(lambda: not mgr._metrics_polling, timeout=3.0))
                self.assertTrue(mgr._saved_low_ram_snapshot)
                snaps = llm.read_crash_reports(10)
                self.assertEqual(len(snaps), 1)
                self.assertEqual(snaps[0]['classified_cause'], 'low_ram_pressure')


if __name__ == '__main__':
    unittest.main()
