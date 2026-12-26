"""One-click agent / harness configuration discovery, backup, surgical merge, and snippet export.

Pure Python stdlib; zero hardcoded local user or drive paths. Supports live hot-reloadable writes for
DeepSeek Harness Desktop (0.3.0-rc.4), OpenAI Codex, OpenCode, and Continue, plus pre-filled snippets
for Cursor, Cline/Roo Code, Claude Code/env, Cherry Studio, and Aider.
"""
import json
import os
import re
import shutil


def _backup_file(path):
    """Create a sibling `.bak` copy before modifying an existing file."""
    if not os.path.isfile(path):
        return None
    bak = path + '.bak'
    shutil.copy2(path, bak)
    return bak


def _atomic_write_text(path, text, private=False):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = '%s.%d.tmp' % (path, os.getpid())
    mode = 0o600 if private else 0o644
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0)
    fd = os.open(tmp, flags, mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(text.encode('utf-8'))
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


def _extract_lnk_exe_target(lnk_path, exe_name='DeepSeek Harness.exe'):
    """Best-effort stdlib scanner for Windows `.lnk` target path without invoking PowerShell."""
    try:
        with open(lnk_path, 'rb') as f:
            raw = f.read(131072)
    except OSError:
        return None
    pat = re.compile(r'([A-Za-z]:\\[^\x00"<>|*?\r\n]+?' + re.escape(exe_name) + r')', re.IGNORECASE)
    for enc in ('utf-16-le', 'latin-1'):
        m = pat.search(raw.decode(enc, errors='ignore'))
        if m:
            cand = m.group(1)
            if os.path.isfile(cand):
                return cand
    return None


def discover_dsh_home():
    """Locate DeepSeek Harness `DSH_HOME` dynamically across env, shortcuts, standard roots, and `~/.dsh`."""
    env_home = os.environ.get('DSH_HOME', '').strip()
    if env_home:
        p = os.path.abspath(env_home)
        return p, os.path.isdir(p)

    if os.name == 'nt':
        lnk_candidates = []
        home = os.path.expanduser('~')
        appdata = os.environ.get('APPDATA', '')
        progdata = os.environ.get('ProgramData', '')
        for base in (
            os.path.join(home, 'Desktop'),
            os.path.join(appdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs') if appdata else '',
            os.path.join(progdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs') if progdata else '',
        ):
            if base and os.path.isdir(base):
                direct = os.path.join(base, 'DeepSeek Harness.lnk')
                if os.path.isfile(direct):
                    lnk_candidates.append(direct)
                sub = os.path.join(base, 'DeepSeek Harness', 'DeepSeek Harness.lnk')
                if os.path.isfile(sub):
                    lnk_candidates.append(sub)
        for lnk in lnk_candidates:
            exe = _extract_lnk_exe_target(lnk)
            if exe:
                exe_dir = os.path.dirname(exe)
                sibling = os.path.abspath(os.path.join(exe_dir, '..', 'dsh-home'))
                if os.path.isdir(sibling):
                    return sibling, True

        localapp = os.environ.get('LOCALAPPDATA', '')
        portable_dir = 'DeepSeek' + 'Harness'
        roots = []
        if localapp:
            roots.append(os.path.join(localapp, 'Programs', 'DeepSeek Harness'))
        for drive in 'CDEFGHIJKLMNOPQRSTUVWXYZ':
            droot = drive + ':\\'
            if os.path.exists(droot):
                roots.append(os.path.join(droot, portable_dir))
        for root in roots:
            dh = os.path.join(root, 'dsh-home')
            if os.path.isdir(dh):
                return os.path.abspath(dh), True
            if os.path.isfile(os.path.join(root, 'app', 'DeepSeek Harness.exe')):
                return os.path.abspath(dh), True

    fallback = os.path.abspath(os.path.expanduser('~/.dsh'))
    return fallback, os.path.isdir(fallback)


def discover_codex_config():
    codex_home = os.environ.get('CODEX_HOME', '').strip() or os.path.expanduser('~/.codex')
    cfg = os.path.abspath(os.path.join(codex_home, 'config.toml'))
    return cfg, os.path.isfile(cfg) or os.path.isdir(codex_home)


def discover_opencode_config(state_dir):
    global_cfg = os.path.abspath(os.path.expanduser('~/.config/opencode/opencode.json'))
    local_cfg = os.path.abspath(os.path.join(state_dir, 'opencode.json')) if state_dir else ''
    detected = os.path.isfile(global_cfg) or os.path.isdir(os.path.dirname(global_cfg)) or bool(shutil.which('opencode'))
    return global_cfg, local_cfg, detected


def discover_continue_config():
    cfg = os.path.abspath(os.path.expanduser('~/.continue/config.json'))
    return cfg, os.path.isfile(cfg) or os.path.isdir(os.path.dirname(cfg))


def _yaml_quote(value):
    return json.dumps(str(value), ensure_ascii=False)


def _patch_top_level_yaml_map_section(lines, section_name, entry_key, entry_lines, inline_empty=False):
    """Upsert `entry_key` inside a top-level YAML mapping (`refs:` or `records:`), preserving siblings verbatim."""
    sec_re = re.compile(r'^([A-Za-z0-9_-]+):\s*(.*)$')
    start_idx = None
    end_idx = len(lines)
    inline_val = ''
    for idx, line in enumerate(lines):
        m = sec_re.match(line.rstrip('\r\n'))
        if m:
            if start_idx is not None:
                end_idx = idx
                break
            if m.group(1) == section_name:
                start_idx = idx
                inline_val = m.group(2).strip()

    if start_idx is None:
        out = list(lines)
        if out and out[-1].strip() != '':
            out.append('\n')
        out.append('%s:\n' % section_name)
        out.extend(entry_lines)
        return out

    # Trim trailing blank lines belonging between sections so we re-attach them cleanly
    sec_tail_end = end_idx
    trailing_blanks = []
    while sec_tail_end > start_idx + 1 and lines[sec_tail_end - 1].strip() == '':
        sec_tail_end -= 1
        trailing_blanks.insert(0, lines[sec_tail_end])

    body = lines[start_idx + 1:sec_tail_end]
    if inline_val in ('{}', 'null', '~') or (inline_empty and not body):
        body = []

    # Locate existing child entry matching entry_key (plain or quoted) at child indent
    child_re = re.compile(r'^( +)(?:%s|%s|%s):(?:\s|$)' % (
        re.escape(entry_key),
        re.escape("'" + entry_key + "'"),
        re.escape('"' + entry_key + '"'),
    ))
    rep_start = None
    rep_end = len(body)
    rep_indent = 2
    for i, bl in enumerate(body):
        cm = child_re.match(bl)
        if cm:
            rep_start = i
            rep_indent = len(cm.group(1))
            for j in range(i + 1, len(body)):
                nxt = body[j]
                if nxt.strip() == '' or nxt.lstrip().startswith('#'):
                    continue
                cur_indent = len(nxt) - len(nxt.lstrip(' '))
                if cur_indent <= rep_indent:
                    rep_end = j
                    break
            break

    if rep_start is not None:
        new_body = body[:rep_start] + entry_lines + body[rep_end:]
    else:
        new_body = list(body) + entry_lines

    return lines[:start_idx] + ['%s:\n' % section_name] + new_body + trailing_blanks + lines[end_idx:]


def patch_dsh_credentials_yaml(existing_text, raw_key, ref_name='DEEPSEEK_COLAB_API_KEY', record_id='llm-pi-ai/deepseek-colab'):
    """Surgically update DSH `.credentials.yaml` while preserving all existing refs and record payloads."""
    text = (existing_text or '').replace('\r\n', '\n')
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith('\n'):
        lines[-1] += '\n'
    if not any(re.match(r'^version:\s*\S+', l) for l in lines):
        lines = ['version: 1\n'] + ([l for l in lines if l.strip() != '{}'] if lines else [])

    ref_lines = ['  %s: %s\n' % (ref_name, _yaml_quote(raw_key))]
    lines = _patch_top_level_yaml_map_section(lines, 'refs', ref_name, ref_lines, inline_empty=True)

    rec_lines = [
        '  %s:\n' % record_id,
        '    kind: api-key\n',
        '    key: %s\n' % _yaml_quote(raw_key),
    ]
    lines = _patch_top_level_yaml_map_section(lines, 'records', record_id, rec_lines, inline_empty=True)
    return ''.join(lines)


def _split_yaml_seq_items(text):
    """Split top-level YAML sequence file into (preamble_lines, list_of_item_line_lists)."""
    norm = (text or '').replace('\r\n', '\n')
    raw_lines = norm.splitlines(keepends=True)
    if raw_lines and not raw_lines[-1].endswith('\n'):
        raw_lines[-1] += '\n'
    # Empty sequence literal `[]`
    non_comment = [l.strip() for l in raw_lines if l.strip() and not l.strip().startswith('#')]
    if not non_comment or non_comment == ['[]']:
        preamble = [l for l in raw_lines if l.strip().startswith('#')]
        return preamble, []

    preamble = []
    items = []
    current = None
    for line in raw_lines:
        if re.match(r'^-\s+', line):
            if current is not None:
                items.append(current)
            current = [line]
        elif current is None:
            preamble.append(line)
        else:
            current.append(line)
    if current is not None:
        items.append(current)
    return preamble, items


def _yaml_item_id(item_lines):
    joined = ''.join(item_lines)
    m = re.search(r'(?m)^(?:-\s+|\s{2})id:\s*[\'"]?([^\'"\s#]+)[\'"]?\s*$', joined)
    return m.group(1) if m else ''


def _format_dsh_provider_block(base_url, model_gen='1214', context_window=262144, images=True, indent=6):
    pad = ' ' * indent
    p1 = ' ' * (indent + 2)
    p2 = ' ' * (indent + 4)
    inputs = '[text, image]' if images else '[text]'
    ctx = max(4096, int(context_window or 262144))
    # Set output ceiling at provider level (`defaultMaxTokens`) rather than per-model `maxTokens`.
    # In DSH `dsh-llm-pi-ai` + `dsh-compaction-basic`, model-level `maxTokens` is double-deducted
    # alongside `headroomTokens` (65,536), collapsing 262K compaction threshold to 65.5K and causing
    # repeated "summary is not smaller than the shadowed content" failures. Provider `defaultMaxTokens`
    # keeps full dynamic output via `clampMaxTokensToContext` while restoring 196.6K (75%) threshold.
    default_max_tokens = min(131072, max(1024, ctx // 2))
    gen = str(model_gen or '1214')
    models = [
        ('ds41', 'DeepSeek V4.1 Flash (%s · 标准思考)' % gen),
        ('ds41-max', 'DeepSeek V4.1 Flash Max (%s · 深度思考)' % gen),
    ]
    lines = [
        '%sdeepseek-colab:\n' % pad,
        '%sdisplayName: %s\n' % (p1, _yaml_quote('DeepSeek Colab G4 (%s)' % gen)),
        '%sapiKeyEnv: DEEPSEEK_COLAB_API_KEY\n' % p1,
        '%sapi: openai-completions\n' % p1,
        '%sbaseURL: %s\n' % (p1, _yaml_quote(base_url)),
        '%sdefaultMaxTokens: %d\n' % (p1, default_max_tokens),
        '%stimeoutMs: 1800000\n' % p1,
        '%sstreamIdleTimeoutMs: 900000\n' % p1,
        '%scompat:\n' % p1,
        '%srequiresReasoningContentOnAssistantMessages: true\n' % p2,
        '%smodels:\n' % p1,
    ]
    for mid, mname in models:
        lines.extend([
            '%s- id: %s\n' % (p1, mid),
            '%sname: %s\n' % (p2, _yaml_quote(mname)),
            '%scontextWindow: %d\n' % (p2, ctx),
            '%sinput: %s\n' % (p2, inputs),
        ])
    return lines


def _upsert_provider_in_llm_pi_ai_item(item_lines, provider_key, provider_block_fn):
    """Preserve sibling providers inside an existing `llm-pi-ai` patch entry while replacing `provider_key`."""
    prov_hdr_idx = None
    prov_indent = 4
    cfg_idx = None
    for idx, line in enumerate(item_lines):
        if re.match(r'^  config:\s*(?:\{\})?\s*$', line):
            cfg_idx = idx
        m = re.match(r'^( +)providers:\s*(\{\})?\s*$', line)
        if m:
            prov_hdr_idx = idx
            prov_indent = len(m.group(1))
            break

    if prov_hdr_idx is None:
        fresh = [
            '- id: llm-pi-ai\n',
            "  name: '@deepseek-ai/dsh-llm-pi-ai'\n",
            '  config:\n',
            '    providers:\n',
        ] + provider_block_fn(indent=6)
        if cfg_idx is not None:
            # Keep existing non-providers config lines intact
            kept = [l for l in item_lines if not re.match(r'^  config:\s*\{\}\s*$', l)]
            insert_at = next((i + 1 for i, l in enumerate(kept) if re.match(r'^  config:\s*$', l)), len(kept))
            return kept[:insert_at] + ['    providers:\n'] + provider_block_fn(indent=6) + kept[insert_at:]
        return fresh

    child_indent = prov_indent + 2
    prov_inline_empty = item_lines[prov_hdr_idx].rstrip().endswith('{}')
    sec_end = len(item_lines)
    for j in range(prov_hdr_idx + 1, len(item_lines)):
        nxt = item_lines[j]
        if nxt.strip() == '' or nxt.lstrip().startswith('#'):
            continue
        if len(nxt) - len(nxt.lstrip(' ')) <= prov_indent:
            sec_end = j
            break

    body = [] if prov_inline_empty else item_lines[prov_hdr_idx + 1:sec_end]
    entry_re = re.compile(r'^ {%d}(?:%s|%s|%s):(?:\s|$)' % (
        child_indent,
        re.escape(provider_key),
        re.escape("'" + provider_key + "'"),
        re.escape('"' + provider_key + '"'),
    ))
    rep_start = None
    rep_end = len(body)
    for i, bl in enumerate(body):
        if entry_re.match(bl):
            rep_start = i
            for j in range(i + 1, len(body)):
                nxt = body[j]
                if nxt.strip() == '' or nxt.lstrip().startswith('#'):
                    continue
                if len(nxt) - len(nxt.lstrip(' ')) <= child_indent:
                    rep_end = j
                    break
            break

    new_entry = provider_block_fn(indent=child_indent)
    if rep_start is not None:
        new_body = body[:rep_start] + new_entry + body[rep_end:]
    else:
        new_body = list(body) + new_entry

    return item_lines[:prov_hdr_idx] + [' ' * prov_indent + 'providers:\n'] + new_body + item_lines[sec_end:]


def patch_dsh_cordis_patch(existing_text, base_url, model_gen='1214', context_window=262144, images=True, set_default=False):
    """Surgically update DSH `profiles/desktop/cordis.patch.yml` preserving sibling plugins & providers."""
    preamble, items = _split_yaml_seq_items(existing_text)
    out_items = []
    found_pi_ai = False
    found_default = False

    def _make_block(indent=6):
        return _format_dsh_provider_block(base_url, model_gen=model_gen, context_window=context_window, images=images, indent=indent)

    default_item = [
        '- id: agent-default-model\n',
        "  name: '@deepseek-ai/dsh-agent-default-model'\n",
        '  config:\n',
        '    provider: deepseek-colab\n',
        '    model: ds41\n',
    ]

    for item in items:
        iid = _yaml_item_id(item)
        if iid == 'llm-pi-ai':
            found_pi_ai = True
            out_items.append(_upsert_provider_in_llm_pi_ai_item(item, 'deepseek-colab', _make_block))
        elif iid == 'agent-default-model' and set_default:
            found_default = True
            out_items.append(default_item)
        else:
            out_items.append(item)

    if not found_pi_ai:
        out_items.append([
            '- id: llm-pi-ai\n',
            "  name: '@deepseek-ai/dsh-llm-pi-ai'\n",
            '  config:\n',
            '    providers:\n',
        ] + _make_block(indent=6))

    if set_default and not found_default:
        out_items.append(default_item)

    chunks = []
    if preamble:
        chunks.append(''.join(preamble).rstrip('\n') + '\n')
    for it in out_items:
        chunks.append(''.join(it).rstrip('\n') + '\n')
    return '\n'.join(chunks)


def import_to_dsh(raw_key, base_url, model_gen='1214', context_window=262144, images=True, set_default=False, dsh_home=None):
    """Write DeepSeek-Colab provider & credential into DeepSeek Harness Desktop (0.3.0-rc.4) with `.bak` backups."""
    if not raw_key:
        raise ValueError('API key plaintext is unavailable; rotate the key first')
    if not dsh_home:
        dsh_home, _ = discover_dsh_home()
    cred_path = os.path.join(dsh_home, '.credentials.yaml')
    patch_path = os.path.join(dsh_home, 'profiles', 'desktop', 'cordis.patch.yml')

    backups = []
    existing_cred = ''
    if os.path.isfile(cred_path):
        with open(cred_path, 'r', encoding='utf-8') as f:
            existing_cred = f.read()
    existing_patch = ''
    if os.path.isfile(patch_path):
        with open(patch_path, 'r', encoding='utf-8') as f:
            existing_patch = f.read()

    b1 = _backup_file(cred_path)
    if b1:
        backups.append(b1)
    b2 = _backup_file(patch_path)
    if b2:
        backups.append(b2)

    _atomic_write_text(cred_path, patch_dsh_credentials_yaml(existing_cred, raw_key), private=True)
    _atomic_write_text(
        patch_path,
        patch_dsh_cordis_patch(
            existing_patch,
            base_url=base_url,
            model_gen=model_gen,
            context_window=context_window,
            images=images,
            set_default=set_default,
        ),
        private=False,
    )
    return {
        'ok': True,
        'target': 'dsh',
        'files_written': [cred_path, patch_path],
        'backup_files': backups,
        'message': '已写入 DeepSeek Harness 桌面端配置并触发热重载（无需重启即可在模型选择器看到 DeepSeek Colab G4）。',
        'command_hint': '打开 DeepSeek Harness → 选择模型 deepseek-colab / ds41' + ('（已设为默认）' if set_default else ''),
    }


def _split_toml_sections(text):
    norm = (text or '').replace('\r\n', '\n')
    lines = norm.splitlines(keepends=True)
    if lines and not lines[-1].endswith('\n'):
        lines[-1] += '\n'
    hdr_re = re.compile(r'^\s*(\[[^\]]+\])\s*(?:#.*)?$')
    preamble = []
    sections = []
    cur_name = None
    cur_lines = []
    for line in lines:
        m = hdr_re.match(line.rstrip('\n'))
        if m:
            if cur_name is None:
                preamble = cur_lines
            else:
                sections.append((cur_name, cur_lines))
            cur_name = m.group(1).strip()
            cur_lines = [line]
        else:
            cur_lines.append(line)
    if cur_name is None:
        preamble = cur_lines
    else:
        sections.append((cur_name, cur_lines))
    return preamble, sections


def patch_codex_toml(existing_text, raw_key, base_url, model_gen='1214', set_default=False):
    preamble, sections = _split_toml_sections(existing_text)
    if set_default:
        new_pre = []
        seen_mp = seen_m = False
        for line in preamble:
            if re.match(r'^\s*model_provider\s*=', line):
                new_pre.append('model_provider = "deepseek_colab"\n')
                seen_mp = True
            elif re.match(r'^\s*model\s*=', line):
                new_pre.append('model = "ds41"\n')
                seen_m = True
            else:
                new_pre.append(line)
        if not seen_mp:
            new_pre.insert(0, 'model_provider = "deepseek_colab"\n')
        if not seen_m:
            new_pre.insert(0, 'model = "ds41"\n')
        preamble = new_pre

    drop = {'[model_providers.deepseek_colab]', '[profiles.deepseek_colab]'}
    kept = [(name, body) for name, body in sections if name not in drop]

    prov_block = [
        '[model_providers.deepseek_colab]\n',
        'name = %s\n' % json.dumps('DeepSeek Colab G4 (%s)' % model_gen, ensure_ascii=False),
        'base_url = %s\n' % json.dumps(base_url, ensure_ascii=False),
        'experimental_bearer_token = %s\n' % json.dumps(raw_key, ensure_ascii=False),
        'wire_api = "chat"\n',
        'stream_idle_timeout_ms = 900000\n',
        'requires_openai_auth = false\n',
    ]
    prof_block = [
        '[profiles.deepseek_colab]\n',
        'model_provider = "deepseek_colab"\n',
        'model = "ds41"\n',
    ]
    kept.append(('[model_providers.deepseek_colab]', prov_block))
    kept.append(('[profiles.deepseek_colab]', prof_block))

    parts = []
    pre_txt = ''.join(preamble).rstrip('\n')
    if pre_txt:
        parts.append(pre_txt + '\n')
    for _, body in kept:
        parts.append(''.join(body).rstrip('\n') + '\n')
    return '\n'.join(parts)


def import_to_codex(raw_key, base_url, model_gen='1214', set_default=False, config_path=None):
    if not raw_key:
        raise ValueError('API key plaintext is unavailable; rotate the key first')
    if not config_path:
        config_path, _ = discover_codex_config()
    existing = ''
    if os.path.isfile(config_path):
        with open(config_path, 'r', encoding='utf-8') as f:
            existing = f.read()
    backups = []
    bak = _backup_file(config_path)
    if bak:
        backups.append(bak)
    _atomic_write_text(config_path, patch_codex_toml(existing, raw_key, base_url, model_gen=model_gen, set_default=set_default), private=True)
    return {
        'ok': True,
        'target': 'codex',
        'files_written': [config_path],
        'backup_files': backups,
        'message': '已写入 Codex config.toml（保留所有现有 MCP 与项目配置，原文件已备份为 .bak）。',
        'command_hint': 'codex' if set_default else 'codex -p deepseek_colab',
    }


def _build_opencode_provider(base_url, api_key_val, model_gen='1214', context_window=262144, images=True, effort='50'):
    gen = str(model_gen or '1214')
    ctx = max(4096, int(context_window or 262144))
    image_meta = {'attachment': True, 'modalities': {'input': ['text', 'image'], 'output': ['text']}} if images else {}
    eff_str = str(effort or '50')
    eff_map = (('ds41', eff_str, 65536), ('ds41-max', 'max', 131072))
    models = {
        mid: dict({
            'name': 'DeepSeek-V4.1-Flash-%s, reasoning effort %s' % (gen, e),
            'tool_call': True,
            'reasoning': True,
            'interleaved': {'field': 'reasoning_content'},
            'options': {'reasoningEffort': int(e) if str(e).isdigit() else e},
            'limit': {'context': ctx, 'output': out_lim},
        }, **image_meta)
        for mid, e, out_lim in eff_map
    }
    return {
        'npm': '@ai-sdk/openai-compatible',
        'name': 'DeepSeek-V4.1-Flash-%s on Colab' % gen,
        'options': {
            'baseURL': base_url,
            'apiKey': api_key_val,
            'headerTimeout': 1800000,
            'chunkTimeout': 900000,
        },
        'models': models,
    }


def import_to_opencode(raw_key, base_url, model_gen='1214', context_window=262144, images=True, effort='50',
                       set_default=False, state_dir=None, global_config_path=None):
    if not raw_key:
        raise ValueError('API key plaintext is unavailable; rotate the key first')
    if not global_config_path:
        global_config_path, _, _ = discover_opencode_config(state_dir)
    written = []
    backups = []

    def _merge_file(path, force_default):
        existing = {}
        if os.path.isfile(path):
            bak = _backup_file(path)
            if bak:
                backups.append(bak)
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    existing = loaded
            except (OSError, ValueError):
                existing = {}
        existing.setdefault('$schema', 'https://opencode.ai/config.json')
        existing.setdefault('provider', {})['ds41'] = _build_opencode_provider(
            base_url, raw_key, model_gen=model_gen, context_window=context_window, images=images, effort=effort
        )
        if force_default or 'model' not in existing:
            existing['model'] = 'ds41/ds41'
            existing['small_model'] = 'ds41/ds41'
        _atomic_write_text(path, json.dumps(existing, indent=2, ensure_ascii=False) + '\n', private=True)
        written.append(path)

    _merge_file(global_config_path, set_default)
    if state_dir:
        _merge_file(os.path.join(state_dir, 'opencode.json'), True)

    return {
        'ok': True,
        'target': 'opencode',
        'files_written': written,
        'backup_files': backups,
        'message': '已写入 OpenCode 全局配置并同步 state/opencode.json。',
        'command_hint': 'opencode -m ds41/ds41' if not set_default else 'opencode',
    }


def import_to_continue(raw_key, base_url, model_gen='1214', context_window=262144, config_path=None):
    if not raw_key:
        raise ValueError('API key plaintext is unavailable; rotate the key first')
    if not config_path:
        config_path, _ = discover_continue_config()
    existing = {}
    backups = []
    if os.path.isfile(config_path):
        bak = _backup_file(config_path)
        if bak:
            backups.append(bak)
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, ValueError):
            existing = {}

    title = 'DeepSeek V4.1 Flash (%s) [Colab G4]' % model_gen
    entry = {
        'title': title,
        'provider': 'openai',
        'model': 'ds41',
        'apiBase': base_url,
        'apiKey': raw_key,
        'contextLength': max(4096, int(context_window or 262144)),
    }
    models = existing.get('models') if isinstance(existing.get('models'), list) else []
    filtered = [m for m in models if not (isinstance(m, dict) and (m.get('title') == title or '[Colab G4]' in str(m.get('title', ''))))]
    filtered.insert(0, entry)
    existing['models'] = filtered
    _atomic_write_text(config_path, json.dumps(existing, indent=2, ensure_ascii=False) + '\n', private=True)
    return {
        'ok': True,
        'target': 'continue',
        'files_written': [config_path],
        'backup_files': backups,
        'message': '已写入 Continue config.json（原文件已备份为 .bak）。',
        'command_hint': '在 VS Code / JetBrains Continue 中切换模型为 ' + title,
    }


def build_agent_snippets(raw_key, base_url, model_gen='1214', context_window=262144):
    """Build ready-to-copy configuration snippets for GUI & CLI coding agents."""
    key_txt = raw_key or '<请先轮换或选择含明文的密钥>'
    gen = str(model_gen or '1214')
    ctx = int(context_window or 262144)
    return {
        'cursor': {
            'title': 'Cursor',
            'text': (
                'OpenAI API Key: %s\n'
                'Override OpenAI Base URL: %s\n'
                'Model Names: ds41 (标准思考), ds41-max (深度思考)\n'
                '说明：Cursor Settings → Models 开启 Override OpenAI Base URL 填入上方地址。'
            ) % (key_txt, base_url),
        },
        'cline': {
            'title': 'Cline / Roo Code',
            'text': (
                'API Provider: OpenAI Compatible\n'
                'Base URL: %s\n'
                'API Key: %s\n'
                'Model ID: ds41 (或 ds41-max)\n'
                'Context Window: %d\n'
                'Supports Images: Yes (若控制台开启 Vision)'
            ) % (base_url, key_txt, ctx),
        },
        'claude_env': {
            'title': '环境变量 / CLI / CC-Switch',
            'text': (
                '# PowerShell\n'
                '$env:OPENAI_BASE_URL="%s"\n'
                '$env:OPENAI_API_KEY="%s"\n'
                '$env:DEEPSEEK_COLAB_API_KEY="%s"\n\n'
                '# Bash / macOS / Linux\n'
                'export OPENAI_BASE_URL="%s"\n'
                'export OPENAI_API_KEY="%s"\n'
                'export DEEPSEEK_COLAB_API_KEY="%s"\n\n'
                '# Quick curl check\n'
                'curl -sS %s/models -H "Authorization: Bearer %s"'
            ) % (base_url, key_txt, key_txt, base_url, key_txt, key_txt, base_url, key_txt),
        },
        'cherry_aider': {
            'title': 'Cherry Studio / Aider',
            'text': (
                '# Cherry Studio (OpenAI 兼容服务商)\n'
                'API 地址: %s\n'
                'API 密钥: %s\n'
                '模型 ID: ds41 (标准思考), ds41-max (深度思考)\n\n'
                '# Aider 一键启动\n'
                'aider --openai-api-base "%s" --openai-api-key "%s" --model openai/ds41'
            ) % (base_url, key_txt, base_url, key_txt),
        },
    }


def detect_targets(state_dir):
    dsh_home, dsh_ok = discover_dsh_home()
    codex_cfg, codex_ok = discover_codex_config()
    oc_global, _, oc_ok = discover_opencode_config(state_dir)
    cont_cfg, cont_ok = discover_continue_config()
    return [
        {
            'id': 'dsh',
            'name': 'DeepSeek Harness 桌面端 (dsh)',
            'desc': '写入 .credentials.yaml 与 cordis.patch.yml，实时热重载免重启',
            'detected': dsh_ok,
            'path': os.path.join(dsh_home, 'profiles', 'desktop', 'cordis.patch.yml'),
            'featured': True,
        },
        {
            'id': 'codex',
            'name': 'OpenAI Codex CLI / App',
            'desc': '写入 [model_providers.deepseek_colab] 与 profile，保留现有 MCP 配置',
            'detected': codex_ok,
            'path': codex_cfg,
            'featured': False,
        },
        {
            'id': 'opencode',
            'name': 'OpenCode',
            'desc': '合并写入全局 opencode.json 与 state/opencode.json',
            'detected': oc_ok,
            'path': oc_global,
            'featured': False,
        },
        {
            'id': 'continue',
            'name': 'Continue (VS Code / JetBrains)',
            'desc': '写入 ~/.continue/config.json 的 models 列表',
            'detected': cont_ok,
            'path': cont_cfg,
            'featured': False,
        },
    ]
