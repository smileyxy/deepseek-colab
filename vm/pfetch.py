"""Parallel HTTP range fetcher with strict HTTP 206 / Content-Range / exact-length & streaming SHA256 verification.

Usage: python3 pfetch.py JOBS.json [--workers 64] [--chunk-mb 64] [--log FILE] [--tag NAME] [--no-verify]
"""
import argparse
import hashlib
import json
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

_CONTENT_RANGE_RE = re.compile(r'^bytes\s+(\d+)-(\d+)/(\d+|\*)$', re.IGNORECASE)
_STREAM_READ_BYTES = 1 << 20   # 1 MiB streaming buffer per worker (bounded RAM)
_HASH_READ_BYTES = 4 << 20     # 4 MiB streaming SHA256 buffer (zero large copies)
_HAS_PWRITE = hasattr(os, 'pwrite')


def load_headers(hdr_path):
    headers = {}
    if not hdr_path:
        return headers
    with open(hdr_path, 'r', encoding='utf-8') as f:
        for line in f:
            k, _, v = line.strip().partition(':')
            if k:
                headers[k.strip()] = v.strip()
    return headers


_SENSITIVE_REDIRECT_HEADERS = frozenset({'authorization', 'proxy-authorization', 'cookie'})


def _canonical_origin(url):
    """Return strict (scheme, hostname, effective_port) tuple, or None if invalid/non-HTTP(S)."""
    try:
        p = urllib.parse.urlparse(str(url or ''))
    except ValueError:
        return None
    scheme = (p.scheme or '').lower()
    if scheme not in ('http', 'https'):
        return None
    host = (p.hostname or '').lower().rstrip('.')
    if not host:
        return None
    try:
        port = p.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == 'https' else 80
    return (scheme, host, int(port))


def _is_trusted_hf_auth_url(url):
    """True ONLY for HTTPS port-443 exact huggingface.co or *.huggingface.co domains."""
    origin = _canonical_origin(url)
    if origin is None:
        return False
    scheme, host, port = origin
    if scheme != 'https' or port != 443:
        return False
    return host == 'huggingface.co' or host.endswith('.huggingface.co')


def should_forward_auth(orig_url, target_url):
    """Allow Authorization forwarding ONLY to exact same origin or trusted HTTPS:443 HuggingFace domains."""
    o1 = _canonical_origin(orig_url)
    o2 = _canonical_origin(target_url)
    if o1 is None or o2 is None:
        return False
    if o1 == o2:
        return True
    return _is_trusted_hf_auth_url(orig_url) and _is_trusted_hf_auth_url(target_url)


def headers_for_url(orig_url, target_url, base_headers):
    """Strip Authorization/Proxy-Authorization/Cookie unless target passes strict origin/HF trust check."""
    if not base_headers:
        return {}
    if should_forward_auth(orig_url, target_url):
        return dict(base_headers)
    return {k: v for k, v in base_headers.items() if k.lower() not in _SENSITIVE_REDIRECT_HEADERS}


class _SafeAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that strictly strips sensitive auth headers across origins or scheme/port downgrades."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        orig_url = getattr(req, '_pfetch_orig_url', req.full_url)
        abs_new = urllib.parse.urljoin(req.full_url, newurl)
        new_req._pfetch_orig_url = orig_url
        if not (should_forward_auth(orig_url, abs_new) and should_forward_auth(req.full_url, abs_new)):
            for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                for k in list(hdr_dict.keys()):
                    if k.lower() in _SENSITIVE_REDIRECT_HEADERS:
                        hdr_dict.pop(k, None)
        return new_req


_SAFE_OPENER = urllib.request.build_opener(_SafeAuthRedirectHandler())


def resolve(url, hdr):
    headers = {'Range': 'bytes=0-0'}
    headers.update(load_headers(hdr))
    req = urllib.request.Request(url, headers=headers)
    req._pfetch_orig_url = url
    with _SAFE_OPENER.open(req, timeout=60) as r:
        return r.geturl() if _is_trusted_hf_auth_url(url) else url


def parse_and_validate_range_response(status, headers, req_start, req_end, expected_total=None):
    """Validate strict HTTP 206 Partial Content, exact Content-Range, and Content-Length."""
    if int(status) != 206:
        raise ValueError('expected HTTP 206 Partial Content, got HTTP %s' % status)
    cr_raw = ''
    cl_raw = ''
    if headers is not None:
        cr_raw = str(headers.get('Content-Range') or headers.get('content-range') or '').strip()
        cl_raw = str(headers.get('Content-Length') or headers.get('content-length') or '').strip()
    m = _CONTENT_RANGE_RE.match(cr_raw)
    if not m:
        raise ValueError('missing or malformed Content-Range header: %r' % (cr_raw,))
    cr_start = int(m.group(1))
    cr_end = int(m.group(2))
    cr_total_s = m.group(3)
    if cr_start != int(req_start) or cr_end != int(req_end):
        raise ValueError(
            'Content-Range mismatch: got bytes %d-%d, expected bytes %d-%d'
            % (cr_start, cr_end, int(req_start), int(req_end))
        )
    if expected_total is not None and cr_total_s != '*':
        if int(cr_total_s) != int(expected_total):
            raise ValueError(
                'Content-Range total mismatch: got %s, expected %d' % (cr_total_s, int(expected_total))
            )
    expected_len = int(req_end) - int(req_start) + 1
    if cl_raw:
        try:
            cl_val = int(cl_raw)
        except ValueError:
            raise ValueError('invalid Content-Length header: %r' % (cl_raw,))
        if cl_val != expected_len:
            raise ValueError('Content-Length mismatch: got %d, expected %d' % (cl_val, expected_len))
    return expected_len


def _write_at(fd, data, offset, write_lock):
    mv = memoryview(data)
    written = 0
    total = len(mv)
    if _HAS_PWRITE:
        while written < total:
            n = os.pwrite(fd, mv[written:], offset + written)
            if n <= 0:
                raise OSError('short pwrite at offset %d' % (offset + written))
            written += n
    else:
        with write_lock:
            os.lseek(fd, offset, os.SEEK_SET)
            while written < total:
                n = os.write(fd, mv[written:])
                if n <= 0:
                    raise OSError('short write at offset %d' % (offset + written))
                written += n


def fetch_chunk_verified(url, orig_url, base_headers, fd, write_lock, src_start, src_end_excl, dest_off, expected_total=None, timeout=30):
    """Download one exact byte range [src_start, src_end_excl) and write to fd at dest_off."""
    req_end = int(src_end_excl) - 1
    expected_len = int(src_end_excl) - int(src_start)
    if expected_len <= 0:
        return 0
    hdrs = headers_for_url(orig_url, url, base_headers)
    hdrs['Range'] = 'bytes=%d-%d' % (int(src_start), req_end)
    req = urllib.request.Request(url, headers=hdrs)
    req._pfetch_orig_url = orig_url
    with _SAFE_OPENER.open(req, timeout=timeout) as resp:
        status = getattr(resp, 'status', None)
        if status is None:
            status = resp.getcode()
        parse_and_validate_range_response(status, resp.headers, src_start, req_end, expected_total=expected_total)
        written = 0
        while True:
            buf = resp.read(_STREAM_READ_BYTES)
            if not buf:
                break
            if written + len(buf) > expected_len:
                raise ValueError(
                    'response body exceeded requested range length (%d > %d)' % (written + len(buf), expected_len)
                )
            _write_at(fd, buf, dest_off + written, write_lock)
            written += len(buf)
        if written != expected_len:
            raise ValueError('truncated range body: received %d bytes, expected %d' % (written, expected_len))
        return written


def compute_file_sha256(path):
    """Streaming SHA256 digest with bounded 4 MiB buffer."""
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            blk = f.read(_HASH_READ_BYTES)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


DEFAULT_SHA256_MAX_BYTES = 16 * (1024 ** 3)  # Auto-verify <=16 GiB (dspark/mmproj/small shards); avoid 1-3 min single-thread stall on 110 GiB Engram


def should_verify_job_sha256(job, max_bytes=DEFAULT_SHA256_MAX_BYTES, verify_all=False):
    """Verify SHA256 for complete unpunched files with a trusted 64-hex SHA256 within max_bytes.

    Large shards (>16 GiB, e.g. 110.6 GB Engram) rely on HTTPS TLS + strict HTTP 206 Content-Range
    and exact chunk/file byte verification by default so cold start is not stalled for minutes by
    single-threaded SHA256; pass verify_all=True (or --verify-all / PFETCH_VERIFY_LARGE_SHA256=1) to force.
    """
    sha = str(job.get('sha256') or '').strip().lower()
    if len(sha) != 64:
        return False
    if int(job.get('src_off', 0) or 0) != 0 or int(job.get('dest_off', 0) or 0) != 0:
        return False
    size = int(job.get('size', 0) or 0)
    dest_size = job.get('dest_size')
    if dest_size is not None and size != int(dest_size):
        return False
    if (not verify_all) and max_bytes is not None and size > int(max_bytes):
        return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('jobs')
    ap.add_argument('--workers', type=int, default=64)
    ap.add_argument('--chunk-mb', type=int, default=64)
    ap.add_argument('--log')
    ap.add_argument('--tag', default='pfetch')
    ap.add_argument('--no-verify', action='store_true')
    ap.add_argument('--verify-all', action='store_true')
    a = ap.parse_args()
    log_f = open(a.log, 'a', encoding='utf-8') if a.log else sys.stdout
    lk = threading.Lock()

    def say(s):
        with lk:
            log_f.write(time.strftime('%H:%M:%S ') + a.tag + ' ' + s + '\n')
            log_f.flush()

    with open(a.jobs, 'r', encoding='utf-8') as jf:
        jobs = json.load(jf)
    for j in jobs:
        if not j.get('hdr') and os.environ.get('HF_HDR') and _is_trusted_hf_auth_url(j['url']):
            j['hdr'] = os.environ['HF_HDR']

    t0 = time.time()
    final = {}
    base_hdrs = {}
    fds = []
    wlocks = []
    open_flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_BINARY', 0)
    try:
        for i, j in enumerate(jobs):
            base_hdrs[i] = load_headers(j.get('hdr'))
            fd = os.open(j['dest'], open_flags, 0o644)
            if j.get('dest_size') is not None and os.fstat(fd).st_size != int(j['dest_size']):
                os.ftruncate(fd, int(j['dest_size']))
            fds.append(fd)
            wlocks.append(threading.Lock())

        q = queue.Queue()
        chunk = max(1, int(a.chunk_mb)) << 20
        total = 0
        total_chunks = 0
        for i, j in enumerate(jobs):
            s0 = int(j.get('src_off', 0) or 0)
            sz = int(j['size'])
            for s in range(s0, s0 + sz, chunk):
                q.put((i, s, min(s + chunk, s0 + sz)))
                total_chunks += 1
            total += sz

        done = [0]
        completed_chunks = [0]
        errors = []

        def url_of(i, refresh=False):
            u = jobs[i]['url']
            with lk:
                if refresh or u not in final:
                    final[u] = None
            if final.get(u) is None:
                for attempt in range(5):
                    try:
                        r = resolve(u, jobs[i].get('hdr'))
                        with lk:
                            final[u] = r
                        break
                    except Exception as e:
                        say('resolve retry %s: %r' % (os.path.basename(u.split('?')[0]), e))
                        time.sleep(min(2 ** attempt, 16))
            return final.get(u) or u

        def worker_safe():
            try:
                while True:
                    try:
                        i, s, e = q.get_nowait()
                    except queue.Empty:
                        return
                    j = jobs[i]
                    off = int(j.get('dest_off', 0) or 0) + s - int(j.get('src_off', 0) or 0)
                    exp_total = None
                    if int(j.get('src_off', 0) or 0) == 0 and j.get('dest_size') is not None and int(j['size']) == int(j['dest_size']):
                        exp_total = int(j['dest_size'])
                    ok_chunk = False
                    last_err = None
                    for attempt in range(8):
                        u = url_of(i)
                        try:
                            n = fetch_chunk_verified(
                                u, j['url'], base_hdrs[i], fds[i], wlocks[i],
                                s, e, off, expected_total=exp_total, timeout=30,
                            )
                            with lk:
                                done[0] += n
                                completed_chunks[0] += 1
                            ok_chunk = True
                            break
                        except urllib.error.HTTPError as exc:
                            last_err = 'HTTP %s' % getattr(exc, 'code', '?')
                            if getattr(exc, 'code', None) in (401, 403, 404, 410):
                                url_of(i, refresh=True)
                        except ValueError as exc:
                            last_err = str(exc)
                            if attempt >= 1:
                                break
                            url_of(i, refresh=True)
                        except Exception as exc:
                            last_err = repr(exc)
                        time.sleep(min(0.25 * (2 ** attempt), 15.0))
                    if not ok_chunk:
                        with lk:
                            errors.append((i, s, e, last_err))
            except BaseException as exc:
                with lk:
                    errors.append((-1, -1, -1, 'worker crashed: %r' % (exc,)))

        n_workers = max(1, min(int(a.workers), max(1, total_chunks)))
        ths = [threading.Thread(target=worker_safe, daemon=True) for _ in range(n_workers)]
        for t in ths:
            t.start()
        last, last_done = time.time(), 0
        while any(t.is_alive() for t in ths):
            time.sleep(0.25)
            now = time.time()
            if now - last >= 5:
                say('%.1f/%.1f GB, last 5 s %.0f MB/s, avg %.0f MB/s' % (
                    done[0] / 1e9, total / 1e9,
                    (done[0] - last_done) / 1e6 / max(0.001, now - last),
                    done[0] / 1e6 / max(0.001, now - t0),
                ))
                last, last_done = now, done[0]
        for t in ths:
            t.join()
    finally:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass

    dt = max(0.001, time.time() - t0)
    if errors or done[0] != total or completed_chunks[0] != total_chunks:
        sample_err = errors[0][3] if errors else ('incomplete transfer %d/%d bytes (%d/%d chunks)' % (done[0], total, completed_chunks[0], total_chunks))
        say('FAILED %d chunks (%d/%d bytes): %s' % (len(errors), done[0], total, sample_err))
        sys.exit(1)

    # Streaming SHA256 verification on complete unpunched files when trusted sha256 is provided
    if not a.no_verify:
        verify_all = bool(a.verify_all or os.environ.get('PFETCH_VERIFY_LARGE_SHA256', '').strip() in ('1', 'true', 'True', 'yes'))
        to_verify = [j for j in jobs if should_verify_job_sha256(j, verify_all=verify_all)]
        if to_verify:
            v_errs = []
            v_q = queue.Queue()
            for j in to_verify:
                v_q.put(j)

            def _hash_worker():
                try:
                    while True:
                        try:
                            j = v_q.get_nowait()
                        except queue.Empty:
                            return
                        want = str(j['sha256']).strip().lower()
                        actual_sz = os.path.getsize(j['dest'])
                        if actual_sz != int(j['size']):
                            with lk:
                                v_errs.append('%s size mismatch: got %d expected %d' % (os.path.basename(j['dest']), actual_sz, int(j['size'])))
                            continue
                        got = compute_file_sha256(j['dest'])
                        if got != want:
                            with lk:
                                v_errs.append('%s SHA256 MISMATCH: got %s expected %s' % (os.path.basename(j['dest']), got, want))
                except BaseException as exc:
                    with lk:
                        v_errs.append('sha256 verify exception: %r' % (exc,))

            v_t0 = time.time()
            v_ths = [threading.Thread(target=_hash_worker, daemon=True) for _ in range(min(len(to_verify), 6))]
            for vt in v_ths:
                vt.start()
            for vt in v_ths:
                vt.join()
            if v_errs:
                say('FAILED integrity check: %s' % '; '.join(v_errs))
                sys.exit(1)
            say('SHA256 OK (%d file%s verified in %.1f s)' % (len(to_verify), '' if len(to_verify) == 1 else 's', time.time() - v_t0))

    say('DONE %.2f GB in %.1f s = %.0f MB/s' % (done[0] / 1e9, dt, done[0] / 1e6 / dt))
    if a.log:
        log_f.close()


if __name__ == '__main__':
    main()
