# AGENT_START_HERE

You are an AI agent helping someone use this repo. Read this file fully; it is enough to set the project up, run it, connect apps to it and fix the usual problems. Deeper references: `SETUP.md` (English user guide), `docs/README_CN.md` (complete Chinese guide), `deploy/README.md` (Docker + SWAG + Fail2ban + Cloudflare Tunnel), `docs/how-it-works.md` (internals).

## What this is

`llm.py` turns a Google Colab G4 GPU into a private OpenAI-compatible endpoint and Web Control Plane, defaulting to **`DeepSeek-V4.1-Flash-1214`** (7-shard AtomicChat pre-merged Uncensored or GSQ-RCO Standard, with `full`/`compact`/`lite` Engram modes and `-192 MiB` F32 router cache calibration) while **100% preserving `DeepSeek-V4.1-Flash-1017`** (`--model 1017`). It costs about 8.9 compute units per hour on Google AI Pro / Colab Pro.

```text
client/browser --HTTP(S)/Tunnel/SWAG--> llm.py (:18080, dual-privilege auth + UI) --SSH tunnel--> G4 VM: gate.py (:18080, SHA256 keys) --> llama-server (:18081)
```

- `core/allocator.py` allocates G4 via the official `google-colab-cli` OAuth2 client protocol (balance gate, live G4 adopt, `412` own-GPU fast-fail vs stockout jitter queue, idempotent `notebook_hash`, immediate `unassign` on T4 downgrade), with CLI fallback.
- `vm/models.py` holds exact SHA-256 specs for both `1214` (default `105.4 tok/s` / `--fast` `118.4 tok/s`, Minja-safe `vm/chat_template_1214.jinja`) and `1017` (`105.6 tok/s` / `--fast` `118.7 tok/s`), plus the build-cache fingerprint. All 22 patches in `vm/patches/` remain untouched.
- Dual-privilege auth (`core/auth.py`): `state/admin_key` (`adm-ds41-*` + `HttpOnly; SameSite=Strict` cookie + CSRF) governs the console and `/api/admin/*`; `state/api_key` and additional `sk-ds41-*` keys have per-key `allow_cold_start` and RPM limits. Only SHA-256 hashes (`secrets/client_keys.json`) are sent to the VM.
- 3-layer watchdog: gateway/local `core/watchdog.py` + Windows sleep/shutdown auto-release `core/power_guard.py` + autonomous in-VM dead-man's switch `vm/vm_watchdog.py` (wipes `/content/secrets` and terminates the runtime on `hard_cap`, `vm_idle_timeout`, `host_orphaned`, or `server_crashed`).

## Commands

| Command | Effect | Costs money? |
| --- | --- | --- |
| `python3 llm.py setup` | installs the CLI (asks), Google login, `state/api_key`, `state/admin_key`, `state/opencode.json` | no |
| `python3 llm.py up [--model 1214\|1017] [--engram full\|compact\|lite] [--no-vision] [--no-draft] [--censored] [--no-wait] [--fast]` | setup if needed, starts G4 VM, prints base URL, keys and models | **yes, ~8.9 CU/h until stopped** |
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

1. **Ask before `up` or `serve`.** A running G4 spends the user's compute units, about 9 per hour. Say so in one line and wait for a yes.
2. **Leave nothing running by accident.** When the user is done, or before they shut down or sleep the computer, run `python3 llm.py down` and confirm with `status` that the session shows "not running".
3. **The Google login is interactive.** `setup` prints a URL and waits for a pasted code. Ask the user to run it in their own terminal; you cannot complete it for them.
4. **Treat `state/api_key`, `state/admin_key`, and `state/auth.json` as passwords.** Never paste them into public places, issues or commits. `state/` is git-ignored. Use `state/admin_key` only for console/admin actions and issue scoped `sk-ds41-*` keys (with `allow_cold_start=False` when sharing publicly) for inference clients.
5. **Never start `colab ssh --proxy-mode` yourself for a session that `colab sessions` does not list.** It silently creates a new paid VM. `llm.py` guards against this; don't bypass it.
6. **Don't reorder or edit `vm/patches/`.** Later patches anchor on code that earlier ones insert, so `series` order matters, and the build commit is pinned.
7. **Windows works natively** in PowerShell or cmd (`python llm.py up`); setup, login and start were tested there, although Google's CLI officially supports only Linux and macOS. WSL2 is the fallback.
8. **Settings belong to the user.** Without a terminal, `up` asks nothing and uses `state/settings.json` or the defaults, and returns right after printing the endpoint. To change them, have the user run `python3 llm.py settings`, or edit `state/settings.json` with their OK: `images` (true or false), `context` (4096-262144 tokens), `effort` (1-100, `low`, `high`, `max`), `idle_min` (1-120), `max_hours` (1-24), `uncensor` (true or false).

## Helping a user from zero

1. Check the prerequisites: `python3 --version` (3.9+; on Windows `python --version`), `ssh -V`.
2. Ask the user to run `python3 llm.py setup` in their terminal. It installs `google-colab-cli==0.7.5` via uv or pipx and starts the login.
3. With their OK, run `python3 llm.py up`. Wait about 4 minutes; progress lines start with `vm`.
4. Hand over the printed base URL and key, and configure their app:
   - opencode: `python3 llm.py opencode [project folder]`, or merge the `provider` block of `state/opencode.json` into their config.
   - OpenAI SDK, curl or any "OpenAI-compatible" provider: base URL `http://127.0.0.1:18080/v1`, key from `state/api_key`.
   - Models are `ds41` (effort 50) and `ds41-max` (effort max).
5. Check it with `python3 llm.py ask "Hello!"`. Tell them: the GPU stops after 10 idle minutes and restarts on the next request (about 4 minutes); `down` stops it now.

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
| endpoint dead but the VM may still run | crash or reboot of the user's computer | `python3 llm.py down`; it adopts and stops the session |

Settings are environment variables (`LLM_IDLE_MIN`, `LLM_MAX_HOURS`, `LLM_PORT`, `LLM_IMAGES`, `LLM_CONTEXT`, `LLM_PROFILE`, `LLM_BIND`, `HF_TOKEN`, `UNCENSOR`, `DRAFT`, `LLM_MIN_BALANCE`). The full table is in `SETUP.md`. They take effect when the background endpoint starts, so run `down` first.

## Facts you can quote

These were measured on the G4 at reasoning effort max, one answer stream at a time:

- **Decode:** 105.6 tok/s (default) and 118.7 tok/s (`--fast`), averages of six fixed answers.
- **Time to first token:** 9.9 s at 8K and 27.8 s at 32K (default); 8.8 s and 23.4 s (`--fast`). About 1 s for cached follow-ups. 208 s for a 244K-token prompt.
- **Long context:** needle-in-a-haystack 5/5 at 247K tokens. Image tests 6/6.
- **Cost:** about 8.9 compute units per GPU hour. Each start takes about 4 minutes and downloads about 260 GB (free).
- **Weights:** ISTA-DASLab's GSQ-RCO IQ2_XXS (2.0 bits per weight on average), which matched the original on their AIME25, GPQA-Diamond and LiveCodeBench v6 runs at effort 50. AtomicChat's 82 uncensored tensors are spliced in.
- **Lossless speedups:** every speedup was checked against the build before it on the same weights: same tokens, or a greedy KL divergence of at most 0.0025. The 2-bit quantization itself is the one loss against the original model.

## Code map

| File | Role |
| --- | --- |
| `llm.py` | CLI entrypoint, `Manager`, `Handler`, dual-gen `boot_vars()`, `build_bundle()` |
| `core/` | `allocator.py`, `auth.py`, `gateway.py`, `headless_keyring.py`, `ledger.py`, `power_guard.py`, `tunnel.py`, `watchdog.py` |
| `vm/models.py`, `vm/chat_template_1214.jinja` | `1214`/`1017` SHA-256 specs, `-192 MiB` cache calibration, build fingerprint, Minja-safe template |
| `vm/boot.sh`, `vm/serve.sh`, `vm/build.sh`, `vm/patches/` | VM cold start, optional build cache, untouched 22-patch `llama.cpp b11963` series |
| `vm/jobs.py`, `vm/pfetch.py`, `vm/mkpatch.py`, `vm/applypatch.py`, `vm/punch.py`, `vm/pin.c`, `vm/gate.py`, `vm/vm_watchdog.py` | downloads, `1017` splice, RAM punching, DMA pinning, multi-key port gate, autonomous in-VM dead-man's switch |
| `ui/`, `desktop/`, `docker/`, `deploy/` | Precision Optical Instrument Deck UI, Windows tray shell, Docker Compose, SWAG & Fail2ban configs |
| `tests/` | offline suite (`0.00 CCU`): `python -B -W default -m unittest discover -s tests -p "test_*.py" -v` (`ProxyTests` run on Linux) |
