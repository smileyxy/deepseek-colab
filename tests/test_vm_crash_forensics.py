"""Isolated offline tests for VM crash forensics capture, ack-early grace before self_destruct,
gate master-only /_gate/crash-report & 503 server_unavailable, host auto-pull + low-RAM warning,
and external CU balance-jump protection."""
import asyncio
import hashlib
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(ROOT, 'vm')
for p in (ROOT, VM_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import llm
import vm_watchdog
from core import auth, gateway, ledger


def _load_gate_isolated(res_dir, secrets_dir, target_port):
    spec = importlib.util.spec_from_file_location('vm_gate_forensics_test_%d' % time.time_ns(), os.path.join(VM_DIR, 'gate.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.RES_DIR = res_dir
    mod.ACTIVITY_FILE = os.path.join(res_dir, 'activity.json')
    mod.SECRETS_DIR = secrets_dir
    mod.MASTER_KEY_FILE = os.path.join(secrets_dir, 'key')
    mod.CLIENT_KEYS_FILE = os.path.join(secrets_dir, 'client_keys.json')
    mod.TARGET = int(target_port)
    mod.STATE = mod.GateState()
    return mod


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class TestVmWatchdogCrashForensics(unittest.TestCase):
    def test_classify_crash_cause_and_redacted_crash_report(self):
        self.assertEqual(
            vm_watchdog.classify_crash_cause('[1234.5] Out of memory: Killed process 4201 (llama-server)', ''),
            'oom_killer',
        )
        self.assertEqual(
            vm_watchdog.classify_crash_cause('NVRM: Xid (PCI:0000:00:04): 31, pid=4201', ''),
            'cuda_xid_or_nvrm',
        )
        self.assertEqual(
            vm_watchdog.classify_crash_cause('', 'GGML_ASSERT(ctx != nullptr) failed'),
            'segfault',
        )
        self.assertEqual(vm_watchdog.classify_crash_cause('', 'normal exit'), 'unknown')

        with tempfile.TemporaryDirectory() as td:
            srv_log = os.path.join(td, 'server.log')
            fake_hf = 'hf_' + 'SecretToken123456789012'
            with open(srv_log, 'w', encoding='utf-8') as f:
                f.write(
                    'Authorization: Bearer sk-ds41-' + 'a' * 36 + '\n'
                    'admin adm-ds41-' + 'b' * 36 + ' ' + fake_hf + '\n'
                    'contact user@example.org\n'
                    'llama_kv_cache: slot 0 decoding\n'
                )
            with open(os.path.join(td, 'activity.json'), 'w', encoding='utf-8') as f:
                json.dump({'inflight': 2, 'total_requests': 443}, f)
            meminfo_p = os.path.join(td, 'meminfo')
            with open(meminfo_p, 'w', encoding='utf-8') as f:
                f.write(
                    'MemTotal:       197132288 kB\n'
                    'MemAvailable:     2097152 kB\n'
                    'Shmem:          120586240 kB\n'
                    'Mlocked:         68157440 kB\n'
                )

            def fake_runner(argv, timeout=5.0):
                if argv[0] == 'dmesg':
                    return '[100.1] Out of memory: Killed process 9999 (llama-server) total-vm:190GB\n[100.2] normal tail'
                if argv[0] == 'free':
                    return 'Mem: 192512 190000 2512'
                if argv[0] == 'df':
                    return 'tmpfs 182G 175G 7G 97% /mnt/ram'
                if argv[0] == 'nvidia-smi':
                    return '0, 1200, 97887, 49, P8'
                return ''

            rep = vm_watchdog.collect_crash_report(
                res_dir=td,
                crash_id=1,
                boot_t0=time.time() - 3100,
                last_server_pid=9999,
                cmd_runner=fake_runner,
                meminfo_path=meminfo_p,
            )
            self.assertEqual(rep['classified_cause'], 'oom_killer')
            self.assertEqual(rep['crash_id'], 1)
            self.assertEqual(rep['meminfo_gib']['MemAvailable'], 2.0)
            self.assertEqual(rep['meminfo_gib']['Shmem'], 115.0)
            self.assertEqual(rep['meminfo_gib']['Mlocked'], 65.0)
            self.assertTrue(os.path.isfile(os.path.join(td, 'crash_report.json')))
            self.assertTrue(os.path.isfile(os.path.join(td, 'crash_report.txt')))
            self.assertTrue(os.path.isfile(os.path.join(td, 'server.crash.1.log')))

            with open(os.path.join(td, 'crash_report.json'), encoding='utf-8') as f:
                raw_json = f.read()
            self.assertNotIn('a' * 20, raw_json)
            self.assertNotIn('b' * 20, raw_json)
            self.assertNotIn(fake_hf, raw_json)
            self.assertNotIn('user@example.org', raw_json)
            self.assertLessEqual(len(raw_json.encode('utf-8')), vm_watchdog.MAX_CRASH_REPORT_BYTES + 2048)

    def test_wait_for_crash_report_grace_ack_early_and_capped(self):
        with tempfile.TemporaryDirectory() as td:
            clock = {'t': 100.0}
            slept = []

            def fake_sleep(dt):
                slept.append(dt)
                clock['t'] += dt
                if len(slept) == 2:
                    with open(os.path.join(td, 'crash_report_acked'), 'w', encoding='utf-8') as f:
                        f.write('1\n')

            acked = vm_watchdog.wait_for_crash_report_grace(
                td, crash_id=1, grace_s=20.0, poll_s=0.5, sleep_fn=fake_sleep, now_fn=lambda: clock['t']
            )
            self.assertTrue(acked)
            self.assertEqual(len(slept), 2)

            # Without ack, capped strictly at <=30s even if caller passes 999s
            os.remove(os.path.join(td, 'crash_report_acked'))
            clock['t'] = 200.0
            slept.clear()
            acked2 = vm_watchdog.wait_for_crash_report_grace(
                td, crash_id=2, grace_s=999.0, poll_s=5.0,
                sleep_fn=lambda dt: (slept.append(dt), clock.__setitem__('t', clock['t'] + dt)),
                now_fn=lambda: clock['t'],
            )
            self.assertFalse(acked2)
            self.assertAlmostEqual(sum(slept), 30.0, places=2)

    def test_watchdog_server_crashed_captures_then_immediately_self_destructs(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, 'READY'), 'w', encoding='utf-8') as f:
                f.write('ok\n')
            with open(os.path.join(td, 'server.pid'), 'w', encoding='utf-8') as f:
                f.write('999999\n')
            with open(os.path.join(td, 'server.log'), 'w', encoding='utf-8') as f:
                f.write('CUDA error: illegal memory access\n')

            destruct_calls = []
            env_patch = {
                'VM_RES_DIR': td,
                'VM_SECRETS_DIR': os.path.join(td, 'secrets'),
                'IDLE_MIN': '0',
                'MAX_HOURS': '24',
                'HOST_HEARTBEAT_TIMEOUT_S': '900',
                'VM_WATCHDOG_POLL_S': '0.01',
                'VM_CRASH_REPORT_GRACE_S': '0.05',
                'VM_BOOT_T0': str(time.time() - 600),
            }
            with mock.patch.dict(os.environ, env_patch, clear=False), \
                    mock.patch.object(vm_watchdog, '_pid_alive', return_value=False), \
                    mock.patch.object(vm_watchdog, '_run_cmd_capture', return_value=''), \
                    mock.patch.object(vm_watchdog, 'self_destruct', side_effect=lambda reason, **kw: destruct_calls.append(reason)):
                vm_watchdog.run_loop()

            self.assertEqual(destruct_calls, ['server_crashed'])
            self.assertTrue(os.path.isfile(os.path.join(td, 'crash_report.json')))
            with open(os.path.join(td, 'crash_report.json'), encoding='utf-8') as f:
                rep = json.load(f)
            self.assertEqual(rep['classified_cause'], 'cuda_xid_or_nvrm')


class TestGateCrashEndpointAnd503(unittest.TestCase):
    def test_gate_keeps_healthz_200_returns_clean_503_and_master_only_crash_report(self):
        with tempfile.TemporaryDirectory() as td:
            res_dir = os.path.join(td, 'res')
            sec_dir = os.path.join(td, 'secrets')
            os.makedirs(res_dir, exist_ok=True)
            os.makedirs(sec_dir, exist_ok=True)

            master_key = 'master-secret-key-test-001'
            client_key = 'client-secret-key-test-002'
            with open(os.path.join(sec_dir, 'key'), 'w', encoding='utf-8') as f:
                f.write(master_key)
            with open(os.path.join(sec_dir, 'client_keys.json'), 'w', encoding='utf-8') as f:
                json.dump([{'sha256': hashlib.sha256(client_key.encode()).hexdigest(), 'enabled': True}], f)

            dead_target = _free_port()
            listen_port = _free_port()
            gate = _load_gate_isolated(res_dir, sec_dir, dead_target)

            with open(os.path.join(res_dir, 'crash_report.json'), 'w', encoding='utf-8') as f:
                json.dump({'crash_id': 7, 'at': '2026-12-26 15:31:02', 'classified_cause': 'oom_killer', 'dmesg_hits': ['OOM']}, f)

            ready_evt = threading.Event()
            stop_holder = {}

            def _run_srv():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                stop_evt = asyncio.Event()
                stop_holder['loop'] = loop
                stop_holder['evt'] = stop_evt

                async def _serve():
                    srv = await asyncio.start_server(gate.handle, '127.0.0.1', listen_port)
                    ready_evt.set()
                    async with srv:
                        await stop_evt.wait()

                loop.run_until_complete(_serve())
                loop.close()

            t = threading.Thread(target=_run_srv, daemon=True)
            t.start()
            self.assertTrue(ready_evt.wait(3.0))
            base = 'http://127.0.0.1:%d' % listen_port
            try:
                # 1. /healthz stays 200 so SSH tunnel stays alive during brief report pull grace
                with urllib.request.urlopen(base + '/healthz', timeout=3) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(json.loads(r.read().decode()), {'ok': True})

                # 2. Refused upstream TARGET returns clean 503 server_unavailable (not dropped TCP)
                req_inf = urllib.request.Request(
                    base + '/v1/chat/completions',
                    data=b'{"messages":[]}',
                    headers={'Authorization': 'Bearer ' + client_key, 'Content-Type': 'application/json'},
                    method='POST',
                )
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    urllib.request.urlopen(req_inf, timeout=3)
                self.assertEqual(cm.exception.code, 503)
                err_obj = json.loads(cm.exception.read().decode())
                self.assertEqual(err_obj['error']['type'], 'server_unavailable')

                # 3. /_gate/metrics exposes crash_meta for master key
                req_m = urllib.request.Request(base + '/_gate/metrics', headers={'Authorization': 'Bearer ' + master_key})
                with urllib.request.urlopen(req_m, timeout=3) as r:
                    m_obj = json.loads(r.read().decode())
                self.assertEqual(m_obj['crash_meta']['crash_id'], 7)
                self.assertEqual(m_obj['crash_meta']['classified_cause'], 'oom_killer')

                # 4. /_gate/crash-report rejects client key with 403
                req_c_bad = urllib.request.Request(base + '/_gate/crash-report', headers={'Authorization': 'Bearer ' + client_key})
                with self.assertRaises(urllib.error.HTTPError) as cm_bad:
                    urllib.request.urlopen(req_c_bad, timeout=3)
                self.assertEqual(cm_bad.exception.code, 403)

                # 5. Master key gets report AND writes crash_report_acked=7
                req_c_ok = urllib.request.Request(base + '/_gate/crash-report', headers={'Authorization': 'Bearer ' + master_key})
                with urllib.request.urlopen(req_c_ok, timeout=3) as r:
                    rep = json.loads(r.read().decode())
                self.assertEqual(rep['crash_id'], 7)
                with open(os.path.join(res_dir, 'crash_report_acked'), encoding='utf-8') as f:
                    self.assertEqual(f.read().strip(), '7')
            finally:
                stop_holder['loop'].call_soon_threadsafe(stop_holder['evt'].set)
                t.join(timeout=3.0)


class TestHostCrashPullAndCuJumpGuard(unittest.TestCase):
    def test_host_poll_pulls_crash_report_once_notifies_warns_low_ram_and_exposes_logs(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = llm.Manager()
            mgr.state = 'ready'
            mgr.tunnel_ok = True
            mgr.port = 19998
            mgr.sess = {'name': 'llm-ds41', 't0': 1798200000.0, 'stages': {'allocated': 10.0}}
            notifs = []
            mgr.on_notify = lambda k, t, m: notifs.append((k, t, m))

            crash_pulls = {'n': 0}

            def mock_metrics(port, timeout=2.0):
                return {
                    'crash_meta': {'crash_id': 1, 'at': '2026-12-26 15:31:02', 'classified_cause': 'oom_killer', 'has_report': True},
                    'cpu': {'util_pct': 20.0, 'mem_used_gib': 185.5, 'mem_total_gib': 188.0, 'mem_avail_gib': 2.5, 'shmem_gib': 115.0, 'mlocked_gib': 65.2},
                    'slots': None,
                    'ts': time.time(),
                }

            def mock_crash(port, timeout=3.0):
                crash_pulls['n'] += 1
                return {
                    'crash_id': 1,
                    'at': '2026-12-26 15:31:02',
                    'boot_uptime_s': 18720.0,
                    'classified_cause': 'oom_killer',
                    'meminfo_gib': {'MemAvailable': 2.5, 'Shmem': 115.0, 'Mlocked': 65.2},
                    'dmesg_hits': ['Out of memory: Killed process 4201 (llama-server)'],
                    'server_log_tail': 'Authorization: Bearer sk-ds41-' + 'z' * 36 + '\nlast line',
                }

            with mock.patch.object(llm, 'STATE', td), \
                    mock.patch.object(llm, 'LOG', os.path.join(td, 'llm.log')), \
                    mock.patch.object(llm, 'fetch_vm_metrics', side_effect=mock_metrics), \
                    mock.patch.object(llm, 'fetch_vm_crash_report', side_effect=mock_crash):
                def _wait_idle(cond_fn=None):
                    dl = time.time() + 3.0
                    while time.time() < dl:
                        done = (not mgr._metrics_polling) and (mgr._fetching_crash_key is None)
                        if done and (cond_fn is None or cond_fn()):
                            break
                        time.sleep(0.01)

                try:
                    # Poll 1 & Poll 2 -> crash pulled ONCE, desktop notified ONCE, low-RAM logged ONCE
                    mgr._poll_vm_metrics_async()
                    _wait_idle(lambda: len(llm.read_crash_reports(10)) >= 1 and len(notifs) >= 1)
                    mgr._poll_vm_metrics_async()
                    _wait_idle()
                    time.sleep(0.05)

                    self.assertEqual(crash_pulls['n'], 1, 'Crash report must be deduplicated across polls')
                    saved = llm.read_crash_reports(10)
                    self.assertEqual(len(saved), 1)
                    self.assertEqual(saved[0]['classified_cause'], 'oom_killer')
                    self.assertNotIn('z' * 20, json.dumps(saved[0]))

                    titles = [t for _, t, _ in notifs]
                    self.assertIn('云端推理异常已留证并即将退租', titles)

                    with open(os.path.join(td, 'llm.log'), encoding='utf-8') as f:
                        log_txt = f.read()
                    self.assertEqual(log_txt.count('VM low RAM warning'), 1, 'Low RAM warning must be throttled')
                    self.assertIn('VM crash report #1 saved', log_txt)

                    # Admin /api/admin/logs returns persisted crashes
                    mgr_auth = auth.AuthManager(td)
                    adm = mgr_auth.ensure_initialized()

                    class _H:
                        command = 'GET'
                        headers = {'Authorization': 'Bearer ' + adm, 'Host': '127.0.0.1:18080'}
                        client_address = ('127.0.0.1', 12345)
                        def __init__(self):
                            self.code = None
                            self.buf = b''
                            self.wfile = self
                        def send_response(self, c): self.code = c
                        def send_header(self, k, v): pass
                        def end_headers(self): pass
                        def write(self, b): self.buf += b

                    h = _H()
                    ctx = {
                        'auth': mgr_auth,
                        'mgr': mgr,
                        'read_logs': lambda lim: ['line1'],
                        'read_crash_reports': llm.read_crash_reports,
                        'get_settings': lambda: {'log_retention_days': 7},
                        'vmx_fn': lambda *a, **kw: (1, ''),
                    }
                    gateway.handle_admin_request(h, '/api/admin/logs', 'limit=50', b'', '127.0.0.1', ctx)
                    self.assertEqual(h.code, 200)
                    body = json.loads(h.buf.decode('utf-8'))
                    self.assertEqual(len(body['crashes']), 1)
                    self.assertEqual(body['crashes'][0]['classified_cause'], 'oom_killer')
                finally:
                    _wait_idle()
                    time.sleep(0.05)

    def test_cu_external_balance_jump_guard_live_and_ledger(self):
        self.assertFalse(ledger.is_anomalous_balance_delta(197.26, 16 * 3600, 12.35))
        self.assertTrue(ledger.is_anomalous_balance_delta(853.35, 16 * 3600, 12.35))
        self.assertTrue(ledger.is_anomalous_balance_delta(657.5, 3600, 12.35))
        self.assertFalse(ledger.is_anomalous_balance_delta(12.35, 3600, 12.35))

        mgr = llm.Manager()
        mgr.state = 'ready'
        mgr.tunnel_ok = True
        mgr.live_cu_rate = 12.35
        mgr.live_balance = 883.72
        mgr.sess = {
            'name': 'llm-ds41',
            't0': time.time() - (16 * 3600),
            'balance_start': 1737.07,
            'stages': {'allocated': 10.0},
        }
        st = mgr.status()
        self.assertTrue(st['external_balance_jump'])
        self.assertEqual(st['cu_source'], 'rate_estimated_jump_excluded')
        self.assertAlmostEqual(st['cu'], 16 * 12.35, delta=1.0)

        with tempfile.TemporaryDirectory() as td:
            lg = ledger.BillingLedger(td, default_rate_cu_per_hour=12.35)
            r_norm = lg.record_session('s1', 1000.0, 4600.0, 'idle', balance_start=1000.0, balance_end=987.65, rate_cu_per_hour=12.35)
            r_jump = lg.record_session('s2', 5000.0, 5000.0 + 16 * 3600, 'session gone', balance_start=1737.07, balance_end=883.72, rate_cu_per_hour=12.35)
            self.assertFalse(r_norm['external_balance_jump'])
            self.assertTrue(r_jump['external_balance_jump'])
            self.assertAlmostEqual(r_jump['balance_delta_cu'], 853.35, places=2)
            summ = lg.summary(current_balance=883.72)
            self.assertEqual(summ['anomalous_jump_sessions_count'], 1)
            self.assertAlmostEqual(summ['total_balance_delta_cu'], 12.35, places=2)


if __name__ == '__main__':
    unittest.main()
