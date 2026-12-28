"""Writes the pfetch job list of one download (backbone shards, Engram or DSpark draft) at pinned HF revisions.
usage: python3 jobs.py backbone|engram|draft DEST_DIR OUT.json
Supports MODEL_GEN (1214|1017), UNCENSOR (0|1), ENGRAM_MODE (full|compact|lite) via vm/models.py.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import models


def build_jobs(what, dest, model_gen=None, uncensor=None, engram_mode=None):
    gen = model_gen if model_gen is not None else os.environ.get('MODEL_GEN', '1214')
    unc = uncensor if uncensor is not None else os.environ.get('UNCENSOR', '1')
    em = engram_mode if engram_mode is not None else os.environ.get('ENGRAM_MODE', 'full')
    spec = models.get_model_spec(gen, unc, em)
    if what == 'backbone':
        files = [
            (spec['shards'][i]['url'], spec['shards'][i]['filename'], spec['shards'][i]['size'], spec['shards'][i].get('sha256') or '')
            for i in spec['backbone_indices']
        ]
    elif what == 'engram':
        files = [(spec['engram_url'], spec['engram_local_name'], spec['engram_size'], spec.get('engram_sha256') or '')]
    elif what == 'draft':
        files = [(spec['draft_url'], 'dspark.gguf', spec['draft_size'], spec.get('draft_sha256') or '')]
    else:
        raise ValueError('unknown download kind %r' % (what,))
    out = []
    for u, n, s, sha in files:
        item = {'url': u, 'dest': os.path.join(dest, n), 'dest_size': s, 'src_off': 0, 'dest_off': 0, 'size': s}
        if sha:
            item['sha256'] = sha
        out.append(item)
    return out


def main():
    what, dest, out = sys.argv[1:4]
    jobs = build_jobs(what, dest)
    with open(out, 'w', encoding='utf-8') as f:
        json.dump(jobs, f)
    print('%s: %.2f GB' % (what, sum(j['size'] for j in jobs) / 1e9))


if __name__ == '__main__':
    main()
