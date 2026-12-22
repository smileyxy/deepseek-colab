"""Check that every linked shard has its published byte size. usage: python3 -I checksizes.py MODEL_DIR"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import models


def check_dir(model_dir, model_gen=None, uncensor=None, engram_mode=None):
    gen = model_gen if model_gen is not None else os.environ.get('MODEL_GEN', '1214')
    unc = uncensor if uncensor is not None else os.environ.get('UNCENSOR', '1')
    em = engram_mode if engram_mode is not None else os.environ.get('ENGRAM_MODE', 'full')
    spec = models.get_model_spec(gen, unc, em)
    bad = 0
    results = []
    for idx in sorted(spec['shards']):
        sh = spec['shards'][idx]
        link_name = sh.get('link_name') or sh['filename']
        p = os.path.join(model_dir, link_name)
        s = os.path.getsize(p) if os.path.exists(p) else -1
        ok = s == sh['size']
        results.append((idx, os.path.realpath(p), s, ok))
        bad += 0 if ok else 1
    return bad == 0, results


def main():
    ok, results = check_dir(sys.argv[1])
    for idx, rp, s, good in results:
        print(idx, rp, s, 'ok' if good else 'BAD')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
