---
name: deepseek-colab-dev
description: >-
  Project-specific engineering runbook for DeepSeek-Colab. Activate when modifying
  Colab Public API LRO allocation or cancel paths, the inference queue or SSE proxy,
  desktop WebView2 auth or tray startup, CCU billing/ledger tracking, Google Drive
  cache upload, or running isolated offline verification in this repository.
---

# DeepSeek-Colab Engineering Runbook

Hard constraints live in root `AGENTS.md` and always apply. This skill captures non-obvious protocol invariants and debugging lessons learned in this repository, cleanly separated from current (non-binding) implementation baselines.

## 1. Durable Protocol & Engineering Invariants

### 1.1 Colab Public API LRO Idempotency, Cancel & Recovery
- **Persist `requestId` BEFORE `POST /v1beta/runtimes` (fail-closed)**: Atomically write `nbh`, `runtime_id`, `request_id`, `spec`, and `state=pending_create` to `allocator_nbh.json` before dispatching `POST` (`on_request_id`). If persistence raises `OSError`, **abort before `POST`** and preserve the prior record untouched. If post-POST `on_operation` write fails, retain the pre-persisted `request_id` on disk + in-memory `op_name` and stay fail-closed (`safe_to_clear_nbh=False`).
- **Pending records never expire by TTL & validate consistency fail-closed**: Ordinary `max_age_s` TTL applies only to `idle` records. Pending records (`op_name`/`request_id` non-empty or `state` pending) are cleared only after confirmed terminal failure/stop, and unreadable JSON or inconsistent `nbh`/`runtime_id`/`request_id`/`spec` must fail closed without overwriting disk.
- **Single pending/terminal classification rule**: Clear pending state **only** on (a) confirmed terminal LRO failure (`done=true` with `op.error`, excluding gRPC 6 `ALREADY_EXISTS`) or (b) direct synchronous fresh-create rejection (`phase=create`, no prior pending record). Any `precheck`/`poll`/replay error (`400`/`401`/`403`/`404`/`412`/`429`/5xx/network) keeps pending state (`safe_to_clear_nbh=False`), never mints a different `requestId` on failed LRO lookup, and only replays the same `requestId` if the user still actively requests allocation.
- **Structured HTTP 412 / gRPC 9 `google.rpc.ErrorInfo` classification**: Preserve `ErrorInfo.reason` (`QUOTA_EXCEEDED`, `PERMISSION_DENIED`, `SERVICE_DISABLED`, etc.) so quota/permission denials fast-fail instead of looping as temporary GPU stockout. Also preserve explicit `0` in `PublicProxyInfo(..., 0).token_expires_in_seconds`.
- **Windows subprocess cancel path**: `run_allocator_subprocess()` signals cooperative cancel via child `stdin` (`CANCEL\n`), waits briefly for LRO-aware `_inspect_after_cancel()`, and falls back to shared `inspect_cancel_state()` (read-only, zero `unassign`, reads `allocator_nbh.json` **regardless** of whether Public API config loaded; missing config, unreadable record, or uncertain `GET` fails closed).
- **External instance ownership**: Never adopt or release an unmanaged cloud G4 without server-side ownership proof (`GET /v1beta/runtimes/r-<nbh>` or explicit user action). VRAM verification uses structured `{status, info, mib}` results rather than regex-scraping raw error text; only a confirmed downgrade (e.g. T4) may be auto-unassigned on a newly allocated instance.
- **Google Drive ADC upload**: When reusing OAuth/ADC credentials for `drive.googleapis.com`, always send `X-Goog-User-Project: <quota_project>` and ensure `drive.googleapis.com` is enabled on the quota project via Service Usage API; otherwise Drive returns HTTP 403 `quota project required`.

### 1.2 Inference Queue & SSE Streaming Semantics
- **Internal unique queue keys**: `InferenceQueue._active` must key active requests by an internally generated unique `slot_id`, never by the untrusted client `X-Request-Id` header. Client `X-Request-Id` is strictly for tracing/response echo so duplicate client IDs cannot overwrite active slots and bypass concurrency limits.
- **True first-token TTFT**: `SseStreamTracker` must start TTFT only on the first non-empty `delta.content`, `delta.reasoning_content`, `delta.tool_calls`, or `text` chunk—never on SSE comments (`: keepalive` / `: prefill`) or empty role-only chunks.
- **`error` strictly overrides `[DONE]`**: Any SSE `data: {"error": ...}`, `{"type": "error"|"response.failed"}`, or named `event: error` frame marks `saw_error = True` and forces `completed_cleanly = False`, classifying the ledger outcome as `upstream_error` with `tok_per_s = None` even if `[DONE]` or `finish_reason` arrives afterward.
- **Clean EOF without terminator**: Flush `SseStreamTracker` **before** writing the HTTP chunked terminator (`0\r\n\r\n`). If a `200 text/event-stream` ends without `[DONE]` or `finish_reason` (and without an upstream error event), emit a sanitized SSE `error` frame before `0\r\n\r\n`, close the connection, classify as `stream_truncated` (`eof_without_done`), and exclude from `tok_per_s`.
- **Never duplicate uncertain POSTs**: Retry upstream connection errors only when zero bytes were transmitted (`connect()` failure). Once the POST body has been sent to `llama-server`, never auto-resubmit on mid-flight drops.
- **No silent request rewriting**: Never overwrite client `max_tokens` or sampling/reasoning parameters inside the proxy to "work around" client truncation; adjust client export templates instead if needed.

### 1.3 Desktop WebView2 Auth, Startup UX & Live CU Settlement
- **Never write session tokens via `document.cookie` over an `HttpOnly` cookie**: Desktop WebView2 establishes its authenticated `HttpOnly; SameSite=Strict` admin cookie + CSRF token via the loopback handshake (`POST /api/admin/desktop-unlock` guarded by per-launch nonce) and runs an idempotent `unlockUI()` path so fresh launches never fail admin actions with `Admin authentication required`.
- **Desktop window visibility & focus**: Windows `.vbs` shortcut launchers running `pythonw.exe` must pass window style `1` (`SW_SHOWNORMAL`), not `0` (`SW_HIDE`), so the WebView2 window opens visibly on launch. Scope keyboard focus outlines to `body.kbd-nav` (`Tab`/`Arrow` listener) to avoid an unwanted startup focus ring on the first nav tab.
- **Live `CU/h` sampling vs post-stop settlement**: Colab's `usage()` burn rate drops to `0.00/hr` once the runtime stops. Sample `current_rate` while the G4 is active, compute real-time estimate from active burn rate, and settle exact final session spend on `down` using `(balance_start - balance_end)`.

### 1.4 Isolated Offline Verification Checklist
1. Check `state/llm.log` byte length before and after tests to confirm zero leakage into real state.
2. Syntax check modified Python and JS files:
   - `python -B -m py_compile <changed_py_files>`
   - `node --check ui/app.js` (when UI JS changed)
3. Run the full offline test suite (0.00 CCU, including `tests/test_privacy_hygiene.py`):
   - `python -B -W default -m unittest discover -s tests -p "test_*.py" -v`
4. For UI changes, serve an isolated mock console on a non-`18080` port using temporary state, verify layout/interactions visually or via audit script, and terminate the temporary process afterward.

## 2. Current Implementation Baseline (Non-Binding, Subject to Upgrade)

The values below describe **how the codebase is currently configured**, not permanent rules. Update them freely whenever upstream CLIs, GPUs, models, or UX requirements evolve:

- **Colab CLI adapter**: Currently targets `google-colab-cli>=0.8.1` using a dedicated `public_api.json` config so `0.8.1` update checks cannot strip `quota_project`, while `PublicApiClient` auto-delegates when future CLI `1.0.0+` ships native Public API support.
- **Inference concurrency & queue defaults**: Currently `-np 2` slots, `max_queue = 20`, `queue_timeout_s = 1200` (all configurable via settings/env).
- **Agent export model defaults**: Currently exports deduplicated `ds41` and `ds41-max` (OpenCode: `output` 65536 / 131072; DeepSeek Harness `llm-pi-ai`: provider-level `defaultMaxTokens` capped at `min(131072, max(1024, ctx // 2))` with no per-model `maxTokens`, avoiding DSH `compaction-basic` double-deduction of `reservedCompletionTokens + headroomTokens`) while `/v1/models` preserves legacy aliases for compatibility.
- **Idle & UI defaults**: Currently `idle_min` accepts `1–720` (UI presets `10m / 30m / 1h / 2h / 3h`), desktop window defaults to `1360×820`, and backend/frontend use `(mtime_ns, size)` file caches, `ETag/304`, SSE diff push, and `document.hidden` polling pause.
