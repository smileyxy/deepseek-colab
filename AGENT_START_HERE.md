# AGENT_START_HERE

You are an AI agent helping someone use this repo. Read this file fully; it is enough to set the project up, run it, connect apps to it and fix the usual problems. Deeper references: `SETUP.md` (English user guide), `docs/README_CN.md` (complete Chinese guide), `deploy/README.md` (Docker + SWAG + Fail2ban + Cloudflare Tunnel), `docs/how-it-works.md` (internals).

## What this is

`llm.py` turns a Google Colab G4 GPU into a private OpenAI-compatible endpoint and Web Control Plane, defaulting to **`DeepSeek-V4.1-Flash-1214`** (7-shard AtomicChat pre-merged Uncensored or GSQ-RCO Standard, with `full`/`compact`/`lite` Engram modes and `-192 MiB` F32 router cache calibration) while **100% preserving `DeepSeek-V4.1-Flash-1017`** (`--model 1017`). Compute-unit burn rate is sampled live from Colab while running (typically `~8.9–12.4 CU/h` on Google AI Pro / Colab Pro; final session cost reconciles exact balance delta).

```text
client/browser --HTTP(S)/Tunnel/SWAG--> llm.py (:18080, dual-privilege auth + bounded FIFO queue + UI) --SSH tunnel--> G4 VM: gate.py (:18080, SHA256 keys) --> llama-server (:18081)
```

- `core/allocator.py` + `core/colab_public_api.py` allocate G4 via the official Colab Public API (`colaboratory.googleapis.com` async LRO + free GCP quota project, one-click setup in Console UI) using `google-colab-cli>=0.8.1` OAuth2 credentials (balance gate, live & external Web G4 adoption, `412` own-GPU fast-fail vs stockout jitter queue, persisted `notebook_hash` + pre-POST `requestId` + `op_name` LRO recovery, immediate `unassign` on confirmed T4 downgrade). Legacy `/tun/m/assign` is blocked by default (`LLM_COLAB_ALLOW_LEGACY_ASSIGN=1` escape hatch only).
- `core/inference_queue.py` provides bounded FIFO request queuing (current default: `2` slots, `20` queued, `1200s` queue timeout) with per-request unique internal `slot_id` isolation, upstream cancel propagation, SSE keepalive, and passive `SseStreamTracker` (true first-token TTFT, `error` > `[DONE]` precedence, truncation detection).
- `vm/models.py` holds exact SHA-256 specs for both `1214` (default `105.4 tok/s` / `--fast` `118.4 tok/s`, Minja-safe `vm/chat_template_1214.jinja`) and `1017` (`105.6 tok/s` / `--fast` `118.7 tok/s`), plus the build-cache fingerprint. All 22 patches in `vm/patches/` remain untouched.
- Dual-privilege auth (`core/auth.py`): `state/admin_key` (`adm-ds41-*` + `HttpOnly; SameSite=Strict` cookie + CSRF) governs the console and `/api/admin/*`; `state/api_key` and additional `sk-ds41-*` keys have per-key `allow_cold_start` and RPM limits. Only SHA-256 hashes (`secrets/client_keys.json`) are sent to the VM.
- 3-layer watchdog: gateway/local `core/watchdog.py` + Windows sleep/shutdown auto-release `core/power_guard.py` + autonomous in-VM dead-man's switch `vm/vm_watchdog.py` (wipes `/content/secrets` and terminates the runtime on `hard_cap`, `vm_idle_timeout`, `host_orphaned`, or `server_crashed`).

## Commands

| Command | Effect | Costs money? |
| --- | --- | --- |
| `python3 llm.py setup` | installs the CLI (asks), Google login, `state/api_key`, `state/admin_key`, `state/opencode.json` | no |
| `python3 llm.py up [--model 1214\|1017] [--engram full\|compact\|lite] [--no-vision] [--no-draft] [--censored] [--no-wait] [--fast]` | setup if needed, starts G4 VM, prints base URL, keys and models | **yes, live-sampled ~8.9–12.4 CU/h until stopped** |
| `python3 llm.py desktop` | launches native Windows Tray Desktop Console (WebView2 + `pystray` + close/sleep protection) | no (until GPU started) |
| `python3 llm.py key list\|add\|revoke\|admin-rotate` | manages multi-client `sk-ds41-*` keys (`--no-cold-start`, `--rpm N`) and rotates `state/admin_key` | no |
| `python3 llm.py tunnel on\|off\|status\|config` | manages dual-mode Cloudflare Tunnel (`--mode gateway\|vm`, `--domain D`, `--token-stdin`) | no |
| `python3 llm.py auth export\|import` | exports/imports encrypted Colab OAuth2 bundle for headless Docker | no |
| `python3 llm.py status` | endpoint state, Colab balance, session, base URL and key | no |
| `python3 llm.py watch` | live view for a human terminal (countdown to auto-stop, cost so far) | no |
| `python3 llm.py settings` | edits saved defaults (`model_gen`, `engram_mode`, `draft`, `images`, `context`, `effort`, `idle_min`, `max_hours`, `uncensor`) | no |
| `python3 llm.py ask "question"` | one streamed answer from the running endpoint (`--max` for effort max) | only while the GPU runs |
| `python3 llm.py opencode [folder]` | starts opencode with the endpoint configured, any shell | only while the GPU runs |
| `python3 llm.py logs` | local redacted log plus VM boot timeline and server log tail | no |
| `python3 llm.py down` | stops GPU, tunnels, watchdog and background endpoint; writes dual-track CCU ledger | no, it saves |
| `python3 llm.py serve` | foreground endpoint + Web Console (`http://127.0.0.1:18080/`); starts GPU on first wake-authorized request | when a wake request arrives |

## Rules for agents

1. **Ask before `up`, `serve`, or `down`.** Starting a G4 spends compute units (`~8.9–12.4 CU/h` live-sampled), and stopping/restarting a running G4 can interrupt active workloads. Never allocate, restart, or release a cloud GPU without explicit user authorization.
2. **Confirm release only when explicitly authorized.** When the user explicitly asks to stop the GPU (or approves shutting it down before sleep), run `python3 llm.py down` and confirm with `status` that the session shows "not running".
3. **The Google login is interactive.** `setup` prints a URL and waits for a pasted code. Ask the user to run it in their own terminal; you cannot complete it for them.
4. **Treat `state/api_key`, `state/admin_key`, and `state/auth.json` as passwords.** Never paste them into public places, issues or commits. `state/` is git-ignored. Use `state/admin_key` only for console/admin actions and issue scoped `sk-ds41-*` keys (with `allow_cold_start=False` when sharing publicly) for inference clients.
5. **Never start `colab ssh --proxy-mode` yourself for a session that `colab sessions` does not list.** It silently creates a new paid VM. `llm.py` guards against this; don't bypass it.
6. **Don't reorder or edit `vm/patches/`.** Later patches anchor on code that earlier ones insert, so `series` order matters, and the build commit is pinned.
7. **Windows works natively** in PowerShell or cmd (`python llm.py up`); setup, login and start were tested there, although Google's CLI officially supports only Linux and macOS. WSL2 is the fallback.
8. **Settings belong to the user.** Without a terminal, `up` asks nothing and uses `state/settings.json` or the defaults, and returns right after printing the endpoint. To change them, have the user run `python3 llm.py settings`, or edit `state/settings.json` with their OK: `images` (true or false), `context` (4096-262144 tokens), `effort` (1-100, `low`, `high`, `max`), `idle_min` (1-720; UI presets `10m/30m/1h/2h/3h`), `max_hours` (1-24), `uncensor` (true or false).

## Helping a user from zero

1. Check the prerequisites: `python3 --version` (3.9+; on Windows `python --version`), `ssh -V`.
2. Ask the user to run `python3 llm.py setup` in their terminal. It installs `google-colab-cli>=0.8.1` via uv or pipx and starts the login; then enable the free GCP quota project via Console UI ("一键开通 Public API") so G4 allocation uses `colaboratory.googleapis.com`.
3. With their OK, run `python3 llm.py up`. Wait about 4 minutes; progress lines start with `vm`.
4. Hand over the printed base URL and key, and configure their app:
   - opencode / DeepSeek Harness: `python3 llm.py opencode [project folder]`, use the Console Agent export tab, or merge the `provider` block of `state/opencode.json` into their config.
   - OpenAI SDK, curl or any "OpenAI-compatible" provider: base URL `http://127.0.0.1:18080/v1`, key from `state/api_key`.
   - Exported models are `ds41` and `ds41-max` (OpenCode sets `output` 65536 / 131072; DeepSeek Harness `llm-pi-ai` sets provider-level `defaultMaxTokens` without per-model `maxTokens` so `compaction-basic` does not double-deduct `reservedCompletionTokens + headroomTokens` on 262K windows); `/v1/models` continues accepting legacy aliases.
5. Check it with `python3 llm.py ask "Hello!"`. Tell them: idle auto-stop follows their configured `idle_enabled` / `idle_min` setting (`state/settings.json` or Console UI; disabled or custom timeout as configured), and `python3 llm.py down` stops the GPU immediately when they choose to release it.

## When something fails

Start with `python3 llm.py status`, then `python3 llm.py logs`. The VM timeline lines (`<seconds>s <time> <event>`) show how far the boot got. A line containing `FAILED`, `died` or `GUARD` aborts the start, and `llm.py` stops the VM by itself.

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| `no G4 GPU from Colab` | no free G4, or no compute units | retry in a few minutes; check the balance |
| `cannot read your balance` | Colab login expired | user runs `python3 llm.py setup` |
| `llama.cpp build FAILED` | build error on the VM | `logs`; retry `up` once; if it repeats, report it with the log |
| `backbone FAILED`, `engram FAILED`, `draft FAILED` | Hugging Face download failed or was rate-limited | retry; if it repeats, set `HF_TOKEN` to the user's token |
| `GUARD: ... MiB RAM available` | VM RAM ran short while loading | retry; then `up --fast` |
| `boot did not finish` | stuck boot | `down`, then `up` |
| `401`, `403` | wrong key, or the app uses a host other than 127.0.0.1 or localhost | fix the app's base URL and key |
| port in use | another program on 18080 | `LLM_PORT=18081` |
| endpoint dead but the VM may still run | crash or reboot of the user's computer | check `status` first; with user confirmation, run `python3 llm.py down` to adopt and stop the session |

Settings are environment variables (`LLM_IDLE_MIN`, `LLM_MAX_HOURS`, `LLM_PORT`, `LLM_IMAGES`, `LLM_CONTEXT`, `LLM_PROFILE`, `LLM_BIND`, `HF_TOKEN`, `UNCENSOR`, `DRAFT`, `LLM_MIN_BALANCE`). The full table is in `SETUP.md`. They take effect when the background endpoint starts, so run `down` first.

## Facts you can quote

These were measured on the G4 at reasoning effort max, one answer stream at a time:

- **Decode:** 105.6 tok/s (default) and 118.7 tok/s (`--fast`), averages of six fixed answers.
- **Time to first token:** 9.9 s at 8K and 27.8 s at 32K (default); 8.8 s and 23.4 s (`--fast`). About 1 s for cached follow-ups. 208 s for a 244K-token prompt.
- **Long context:** needle-in-a-haystack 5/5 at 247K tokens. Image tests 6/6.
- **Cost:** live-sampled from Colab while running (typically `~8.9–12.4 CU/h` depending on tier/pricing); actual ledger settles exact start/end balance delta. Each start takes about 4 minutes and downloads about 260 GB (free).
- **Weights:** ISTA-DASLab's GSQ-RCO IQ2_XXS (2.0 bits per weight on average), which matched the original on their AIME25, GPQA-Diamond and LiveCodeBench v6 runs at effort 50. AtomicChat's 82 uncensored tensors are spliced in.
- **Lossless speedups:** every speedup was checked against the build before it on the same weights: same tokens, or a greedy KL divergence of at most 0.0025. The 2-bit quantization itself is the one loss against the original model.

## Code map

| File | Role |
| --- | --- |
| `llm.py` | CLI entrypoint, `Manager`, `Handler`, dual-gen `boot_vars()`, `build_bundle()` |
| `core/` | `accel.py`, `agent_export.py`, `allocator.py`, `auth.py`, `colab_auth.py`, `colab_public_api.py`, `gateway.py`, `headless_keyring.py`, `inference_queue.py`, `ledger.py`, `live_throughput.py`, `power_guard.py`, `scheduler.py`, `tunnel.py`, `watchdog.py` |
| `vm/models.py`, `vm/chat_template_1214.jinja` | `1214`/`1017` SHA-256 specs, `-192 MiB` cache calibration, build fingerprint, Minja-safe template |
| `vm/boot.sh`, `vm/serve.sh`, `vm/build.sh`, `vm/patches/` | VM cold start, optional build cache, untouched 22-patch `llama.cpp b11963` series |
| `vm/jobs.py`, `vm/pfetch.py`, `vm/mkpatch.py`, `vm/applypatch.py`, `vm/punch.py`, `vm/pin.c`, `vm/gate.py`, `vm/vm_watchdog.py` | downloads, `1017` splice, RAM punching, DMA pinning, multi-key port gate, autonomous in-VM dead-man's switch |
| `ui/`, `desktop/`, `docker/`, `deploy/` | Precision Optical Instrument Deck UI, Windows tray shell, Docker Compose, SWAG & Fail2ban configs |
| `tests/` | offline suite (`0.00 CCU`): `python -B -W default -m unittest discover -s tests -p "test_*.py" -v` (`ProxyTests` run on Linux) |
