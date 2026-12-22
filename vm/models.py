"""Unified model registry for DeepSeek-V4.1-Flash (1214 default + 1017 preserved).

Pure stdlib module shared by host (llm.py, core/) and Colab VM (boot.sh, jobs.py, checksizes.py, serve.sh).
CLI usage:
  python3 vm/models.py env [MODEL_GEN] [UNCENSOR] [ENGRAM_MODE]
  python3 vm/models.py json [MODEL_GEN] [UNCENSOR] [ENGRAM_MODE]
  python3 vm/models.py build-fingerprint [VM_DIR]
"""
import hashlib
import json
import os
import shlex
import sys

VALID_GENS = ('1214', '1017')
VALID_ENGRAM_MODES = ('full', 'compact', 'lite')

# Measured / adjusted GPU memory layouts on Colab G4 (RTX PRO 6000 Blackwell, 96 GB VRAM, ~188 GB RAM).
# 1214 promotes 40x ffn_gate_inp.weight from BF16 -> F32 (+157.3 MiB), so its cache budget trims 192 MiB.
MODEL_LAYOUTS = {
    '1214': {
        'default': {'UBATCH': '2048', 'MOE_CACHE_MIB': '70238', 'DYN': '110', 'DMA': '0', 'SPEED': '105.4'},
        'fast': {'UBATCH': '3072', 'MOE_CACHE_MIB': '74039', 'DYN': '166', 'DMA': '1', 'SPEED': '118.4'},
    },
    '1017': {
        'default': {'UBATCH': '2048', 'MOE_CACHE_MIB': '70430', 'DYN': '110', 'DMA': '0', 'SPEED': '105.6'},
        'fast': {'UBATCH': '3072', 'MOE_CACHE_MIB': '74231', 'DYN': '166', 'DMA': '1', 'SPEED': '118.7'},
    },
}

_COMMON_1214_BACKBONE_SIZES = {
    1: 5779232,
    2: 455086304,
    4: 37857465952,
    5: 37282531776,
    6: 36755743168,
    7: 26039645760,
}

_1214_UNC_SHAS = {
    1: '6dc8ea53ac8d2a3db43aee954b80b13f6e43c3cc2ed6f33d0bdf8fad1c7f8fff',
    2: '88b0e2a33ccf45dc836aeeba101f00b66af255c675dcece7e72c59fad96d0c84',
    4: '39ce17dfcb4b96aa4d7cc4d46fd5f8d42545f154943b234008bb1589006746c2',
    5: '4ea768091908ab3cd2109fb72da2a551401ad1560dd4bfce8b5ed41beaef1346',
    6: 'c1d54cb8c09d764cd831525adc0e3511c79c3cc2f0e181a1ad2cb1849cfcd6fa',
    7: '36fc2ac30d44eee1025c250cd19218ffeaf12418dd17d5704fe05ff27bf70acd',
}

_1214_STD_SHAS = {
    1: '6dc8ea53ac8d2a3db43aee954b80b13f6e43c3cc2ed6f33d0bdf8fad1c7f8fff',
    2: '88b0e2a33ccf45dc836aeeba101f00b66af255c675dcece7e72c59fad96d0c84',
    4: 'fe767d9528510fe33c1b41b0580cfbb66cfdbb8c1cae5c203542ca7bcc02fc09',
    5: 'fedaafc99b59a9366ea97a25bc9bc00e5c8e117fa1f6ce939f4921e0781f9417',
    6: '94fe94bf30a2060355cec24645aa635e69752cea93a301b1b2160b635233a0e3',
    7: '5b00bbff550918c9e641b0260678b601293c1c344ab7e3bb3cc1fe261d45f50e',
}

_1214_ENGRAM = {
    'full': {
        'size': 110595290592,
        'sha256': 'b3540b5769fe93263ecaad4d231cfc66cc68bc777b9f333193ba228578530b93',
        'prefix': 'DeepSeek-V4.1-Flash-1214-GSQ-RCO-IQ2_XXS',
        'std_dir': 'IQ2_XXS/',
        'quant': 'IQ4_NL',
        'fetch_body': True,
    },
    'compact': {
        'size': 84482513692,
        'sha256': 'c54e1f6e0b73d74535f59659674de9b6b142611fa8e1d28189b5c1d925c96f6b',
        'prefix': 'DeepSeek-V4.1-Flash-1214-GSQ-RCO-IQ2_XXS-Engram-Q3_K',
        'std_dir': 'IQ2_XXS-Engram-Q3_K/',
        'quant': 'Q3_K',
        'fetch_body': True,
    },
    'lite': {
        'size': 110595290592,
        'sha256': '',
        'prefix': 'DeepSeek-V4.1-Flash-1214-GSQ-RCO-IQ2_XXS',
        'std_dir': 'IQ2_XXS/',
        'quant': 'sparse-header',
        'fetch_body': False,
    },
}

_1214_DRAFT_URL = (
    'https://huggingface.co/unsloth/DeepSeek-V4.1-Flash-1214-GGUF/resolve/'
    'd84dcdef7b153330554f89c54070152486b12b8f/dspark-DeepSeek-V4.1-Flash-1214-Q8_0.gguf'
)
_1214_DRAFT_SIZE = 7976914912
_1214_DRAFT_SHA = 'adb95a4eaf057dfbf5b7431e6479e56eaa83ca83af2587675de6d2f0d974c887'

_1214_MMPROJ_URL = (
    'https://huggingface.co/AtomicChat/DeepSeek-V4.1-Flash-1214-GSQ-RCO-GGUF/resolve/'
    '9186e7a54f02a25b8853b21ce8af438806eaf36f/mmproj-DeepSeek-V4.1-Flash-1214-BF16.gguf'
)
_1214_MMPROJ_SIZE = 972208064
_1214_MMPROJ_SHA = 'f64f55130b490ef480df81e86a6cfcdc03e644e0213168428633bc1cca7d1437'

_1017_HF = (
    'https://huggingface.co/ISTA-DASLab/DeepSeek-V4.1-Flash-1017-GSQ-RCO-GGUF/resolve/'
    'a419d74cd28d5b9f8c5e2b9077d11a609c17bc32/'
)
_1017_BACKBONE_SIZES = {
    1: 5780704,
    2: 39535781184,
    3: 39736712000,
    4: 39036908384,
    5: 19923784832,
}
_1017_ENGRAM_NAME = 'DeepSeek-V4.1-Flash-Engram-IQ4_NL.gguf'
_1017_ENGRAM_SIZE = 110595290816
_1017_DRAFT_URL = (
    'https://huggingface.co/unsloth/DeepSeek-V4.1-Flash-1017-GGUF/resolve/'
    '85f81fb970add013033f25e94006713ca2c0aaf2/dspark-DeepSeek-V4.1-Flash-1017-Q8_0.gguf'
)
_1017_DRAFT_SIZE = 7976914240
_1017_DRAFT_SHA = '6ba6ac1b331c540691a209e7fc97dec2a24e295acb1e755c84c7d24a4373927a'
_1017_MMPROJ_URL = _1017_HF + 'mmproj-DeepSeek-V4.1-Flash-1017-BF16.gguf'
_1017_MMPROJ_SIZE = 972208096
_1017_MMPROJ_SHA = '0fdc4b7693f287e9665940cf42bd39c546ffe4f0def89c569d7d0e45d60d2df1'


def get_layout(model_gen='1214', layout_name='default'):
    gen = str(model_gen or '1214')
    if gen not in MODEL_LAYOUTS:
        gen = '1214'
    return dict(MODEL_LAYOUTS[gen][layout_name])


def get_model_spec(model_gen='1214', uncensor=True, engram_mode='full'):
    """Return normalized specification dict for the selected generation/variant/Engram tier."""
    gen = str(model_gen or '1214')
    if gen not in VALID_GENS:
        raise ValueError('unsupported MODEL_GEN %r (expected 1214 or 1017)' % (gen,))
    unc = bool(uncensor) if not isinstance(uncensor, str) else uncensor not in ('0', 'false', 'False', '')
    em = str(engram_mode or 'full').lower()
    if em not in VALID_ENGRAM_MODES:
        raise ValueError('unsupported ENGRAM_MODE %r (expected full, compact, or lite)' % (em,))

    if gen == '1214':
        eg = _1214_ENGRAM[em]
        prefix = eg['prefix']
        total_shards = 7
        backbone_indices = (1, 2, 4, 5, 6, 7)
        punch_indices = (2, 4, 5, 6, 7)
        engram_index = 3
        if unc:
            hf_base = (
                'https://huggingface.co/AtomicChat/DeepSeek-V4.1-Flash-1214-Uncensored-GSQ-RCO-GGUF/resolve/'
                '53ad6e0c5b747e9e882e6855289c1d16af5b6812/'
            )
            shas = _1214_UNC_SHAS
        else:
            hf_base = (
                'https://huggingface.co/AtomicChat/DeepSeek-V4.1-Flash-1214-GSQ-RCO-GGUF/resolve/'
                '9186e7a54f02a25b8853b21ce8af438806eaf36f/' + eg['std_dir']
            )
            shas = _1214_STD_SHAS

        def shard_name(idx):
            return '%s-%05d-of-%05d.gguf' % (prefix, idx, total_shards)

        shards = {}
        for idx in backbone_indices:
            fn = shard_name(idx)
            shards[idx] = {
                'index': idx,
                'role': 'backbone',
                'filename': fn,
                'url': hf_base + fn,
                'size': _COMMON_1214_BACKBONE_SIZES[idx],
                'sha256': shas[idx],
            }
        engram_fn = shard_name(engram_index)
        shards[engram_index] = {
            'index': engram_index,
            'role': 'engram',
            'filename': engram_fn,
            'url': hf_base + engram_fn,
            'size': eg['size'],
            'sha256': eg['sha256'],
        }
        return {
            'model_gen': '1214',
            'uncensor': unc,
            'engram_mode': em,
            'engram_quant': eg['quant'],
            'engram_fetch_body': eg['fetch_body'],
            'needs_splice': False,
            'prefix': prefix,
            'total_shards': total_shards,
            'backbone_indices': backbone_indices,
            'punch_indices': punch_indices,
            'engram_index': engram_index,
            'first_shard_name': shard_name(1),
            'engram_local_name': engram_fn,
            'engram_link_name': engram_fn,
            'engram_url': hf_base + engram_fn,
            'engram_size': eg['size'],
            'engram_sha256': eg['sha256'],
            'shards': shards,
            'draft_url': _1214_DRAFT_URL,
            'draft_size': _1214_DRAFT_SIZE,
            'draft_sha256': _1214_DRAFT_SHA,
            'mmproj_name': 'mmproj-DeepSeek-V4.1-Flash-1214-BF16.gguf',
            'mmproj_url': _1214_MMPROJ_URL,
            'mmproj_size': _1214_MMPROJ_SIZE,
            'mmproj_sha256': _1214_MMPROJ_SHA,
            'chat_template': '/content/vm/chat_template_1214.jinja',
            'aliases': 'ds41,ds41-max,deepseek-v4.1-flash-1214',
            'backbone_bytes': sum(_COMMON_1214_BACKBONE_SIZES.values()),
            'layouts': MODEL_LAYOUTS['1214'],
        }

    # Preserved 1017 stack (ISTA-DASLab 6-shard + optional AtomicChat splice)
    prefix = 'DeepSeek-V4.1-Flash-1017-GSQ-RCO-IQ2_XXS'
    total_shards = 6
    backbone_indices = (1, 2, 3, 4, 5)
    punch_indices = (2, 3, 4, 5)
    engram_index = 6

    def shard_name_1017(idx):
        return '%s-%05d-of-%05d.gguf' % (prefix, idx, total_shards)

    shards = {}
    for idx in backbone_indices:
        fn = shard_name_1017(idx)
        shards[idx] = {
            'index': idx,
            'role': 'backbone',
            'filename': fn,
            'url': _1017_HF + fn,
            'size': _1017_BACKBONE_SIZES[idx],
            'sha256': '',
        }
    shards[engram_index] = {
        'index': engram_index,
        'role': 'engram',
        'filename': _1017_ENGRAM_NAME,
        'link_name': shard_name_1017(engram_index),
        'url': _1017_HF + _1017_ENGRAM_NAME,
        'size': _1017_ENGRAM_SIZE,
        'sha256': '',
    }
    return {
        'model_gen': '1017',
        'uncensor': unc,
        'engram_mode': em,
        'engram_quant': 'sparse-header' if em == 'lite' else 'IQ4_NL',
        'engram_fetch_body': em != 'lite',
        'needs_splice': unc,
        'prefix': prefix,
        'total_shards': total_shards,
        'backbone_indices': backbone_indices,
        'punch_indices': punch_indices,
        'engram_index': engram_index,
        'first_shard_name': shard_name_1017(1),
        'engram_local_name': _1017_ENGRAM_NAME,
        'engram_link_name': shard_name_1017(engram_index),
        'engram_url': _1017_HF + _1017_ENGRAM_NAME,
        'engram_size': _1017_ENGRAM_SIZE,
        'engram_sha256': '',
        'shards': shards,
        'draft_url': _1017_DRAFT_URL,
        'draft_size': _1017_DRAFT_SIZE,
        'draft_sha256': _1017_DRAFT_SHA,
        'mmproj_name': 'mmproj-DeepSeek-V4.1-Flash-1017-BF16.gguf',
        'mmproj_url': _1017_MMPROJ_URL,
        'mmproj_size': _1017_MMPROJ_SIZE,
        'mmproj_sha256': _1017_MMPROJ_SHA,
        'chat_template': '',
        'aliases': 'ds41,ds41-max,deepseek-v4.1-flash-1017',
        'backbone_bytes': sum(_1017_BACKBONE_SIZES.values()),
        'layouts': MODEL_LAYOUTS['1017'],
    }


def compute_build_fingerprint(vm_dir):
    """SHA256 fingerprint covering build.sh, patches/series, and all patch files."""
    h = hashlib.sha256()
    rels = ['build.sh', 'patches/series']
    series_path = os.path.join(vm_dir, 'patches', 'series')
    if os.path.exists(series_path):
        with open(series_path, 'r', encoding='utf-8') as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith('#'):
                    rels.append('patches/' + s)
    # Also include pr30966.diff referenced by apply_pr30966.py
    pr_diff = os.path.join(vm_dir, 'patches', 'pr30966.diff')
    if os.path.exists(pr_diff) and 'patches/pr30966.diff' not in rels:
        rels.append('patches/pr30966.diff')
    for rel in rels:
        p = os.path.join(vm_dir, rel)
        h.update(rel.encode('utf-8') + b'\n')
        if os.path.exists(p):
            with open(p, 'rb') as fh:
                h.update(fh.read().replace(b'\r\n', b'\n'))
        h.update(b'\n---\n')
    return h.hexdigest()


def _print_shell_env(spec):
    pairs = {
        'MODEL_GEN': spec['model_gen'],
        'ENGRAM_MODE': spec['engram_mode'],
        'ENGRAM_QUANT': spec['engram_quant'],
        'ENGRAM_FETCH_BODY': '1' if spec['engram_fetch_body'] else '0',
        'NEEDS_SPLICE': '1' if spec['needs_splice'] else '0',
        'PREFIX': spec['prefix'],
        'TOTAL_SHARDS': str(spec['total_shards']),
        'BACKBONE_INDICES': ' '.join(str(i) for i in spec['backbone_indices']),
        'PUNCH_INDICES': ' '.join(str(i) for i in spec['punch_indices']),
        'ENGRAM_INDEX': str(spec['engram_index']),
        'FIRST_SHARD_NAME': spec['first_shard_name'],
        'ENGRAM_LOCAL_NAME': spec['engram_local_name'],
        'ENGRAM_LINK_NAME': spec['engram_link_name'],
        'ENGRAM_URL': spec['engram_url'],
        'ENGRAM_SIZE': str(spec['engram_size']),
        'DRAFT_SIZE': str(spec['draft_size']),
        'DRAFT_SHA': spec['draft_sha256'],
        'MMPROJ_NAME': spec['mmproj_name'],
        'MMPROJ_URL': spec['mmproj_url'],
        'MMPROJ_SIZE': str(spec['mmproj_size']),
        'MMPROJ_SHA': spec['mmproj_sha256'],
        'CHAT_TEMPLATE': spec['chat_template'],
        'ALIASES': spec['aliases'],
        'BACKBONE_GB': '%.1f' % (spec['backbone_bytes'] / 1e9),
        'ENGRAM_GB': '%.1f' % (spec['engram_size'] / 1e9),
    }
    for k, v in pairs.items():
        print('%s=%s' % (k, shlex.quote(v)))


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else 'env'
    if cmd == 'build-fingerprint':
        vdir = args[1] if len(args) > 1 else os.path.dirname(os.path.abspath(__file__))
        print(compute_build_fingerprint(vdir))
        return 0
    gen = args[1] if len(args) > 1 else os.environ.get('MODEL_GEN', '1214')
    unc = args[2] if len(args) > 2 else os.environ.get('UNCENSOR', '1')
    em = args[3] if len(args) > 3 else os.environ.get('ENGRAM_MODE', 'full')
    spec = get_model_spec(gen, unc, em)
    if cmd == 'env':
        _print_shell_env(spec)
    elif cmd == 'json':
        print(json.dumps(spec, indent=2))
    else:
        sys.exit('usage: models.py [env|json] [MODEL_GEN] [UNCENSOR] [ENGRAM_MODE] | build-fingerprint [VM_DIR]')
    return 0


if __name__ == '__main__':
    sys.exit(main())
