"""Offline unit tests for 1214/1017 dual-generation model specs, minja template, and build cache fingerprint."""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(ROOT, 'vm')
for p in (ROOT, VM_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import checksizes
import jobs
import models


class TestDualGenModels(unittest.TestCase):
    def test_1214_uncensored_full_engram(self):
        spec = models.get_model_spec('1214', uncensor=True, engram_mode='full')
        self.assertEqual(spec['total_shards'], 7)
        self.assertEqual(spec['engram_index'], 3)
        self.assertEqual(spec['backbone_indices'], (1, 2, 4, 5, 6, 7))
        self.assertEqual(spec['punch_indices'], (2, 4, 5, 6, 7))
        self.assertFalse(spec['needs_splice'])
        self.assertTrue(spec['engram_fetch_body'])
        self.assertEqual(spec['engram_quant'], 'IQ4_NL')
        self.assertEqual(spec['engram_size'], 110595290592)
        self.assertEqual(spec['draft_size'], 7976914912)
        self.assertEqual(spec['mmproj_size'], 972208064)
        self.assertEqual(len(spec['shards'][3]['sha256']), 64)
        self.assertEqual(spec['layouts']['default']['MOE_CACHE_MIB'], '70238')
        self.assertEqual(spec['layouts']['fast']['MOE_CACHE_MIB'], '74039')
        self.assertIn('chat_template_1214.jinja', spec['chat_template'])

    def test_1214_standard_compact_and_lite(self):
        std = models.get_model_spec('1214', uncensor=False, engram_mode='compact')
        self.assertIn('AtomicChat/DeepSeek-V4.1-Flash-1214-GSQ-RCO-GGUF', std['shards'][4]['url'])
        self.assertIn('IQ2_XXS-Engram-Q3_K/', std['shards'][4]['url'])
        self.assertEqual(std['engram_quant'], 'Q3_K')
        self.assertEqual(std['engram_size'], 84482513692)
        self.assertTrue(std['engram_fetch_body'])
        self.assertNotEqual(std['shards'][4]['sha256'], models.get_model_spec('1214', True, 'full')['shards'][4]['sha256'])

        lite = models.get_model_spec('1214', uncensor=True, engram_mode='lite')
        self.assertFalse(lite['engram_fetch_body'])
        self.assertEqual(lite['engram_quant'], 'sparse-header')

    def test_1017_preserved_intact(self):
        unc = models.get_model_spec('1017', uncensor=True, engram_mode='full')
        self.assertEqual(unc['total_shards'], 6)
        self.assertEqual(unc['engram_index'], 6)
        self.assertEqual(unc['backbone_indices'], (1, 2, 3, 4, 5))
        self.assertTrue(unc['needs_splice'])
        self.assertEqual(unc['layouts']['default']['MOE_CACHE_MIB'], '70430')
        self.assertEqual(unc['layouts']['fast']['MOE_CACHE_MIB'], '74231')
        std = models.get_model_spec('1017', uncensor=False, engram_mode='full')
        self.assertFalse(std['needs_splice'])

    def test_jobs_and_checksizes(self):
        j_bb = jobs.build_jobs('backbone', '/mnt/ram/m', model_gen='1214', uncensor=True, engram_mode='full')
        self.assertEqual(len(j_bb), 6)
        self.assertFalse(any('-00003-of-00007' in j['dest'] for j in j_bb))
        j_eg = jobs.build_jobs('engram', '/mnt/ram/m', model_gen='1214', uncensor=True, engram_mode='full')
        self.assertEqual(len(j_eg), 1)
        self.assertIn('-00003-of-00007', j_eg[0]['dest'])
        j_dr = jobs.build_jobs('draft', '/mnt/ram/m', model_gen='1214', uncensor=True, engram_mode='full')
        self.assertEqual(j_dr[0]['size'], 7976914912)

        with tempfile.TemporaryDirectory() as td:
            ok, results = checksizes.check_dir(td, model_gen='1214', uncensor=True, engram_mode='full')
            self.assertFalse(ok)
            self.assertEqual(len(results), 7)

    def test_chat_template_1214_minja_compatible(self):
        path = os.path.join(VM_DIR, 'chat_template_1214.jinja')
        self.assertTrue(os.path.exists(path))
        with open(path, 'r', encoding='utf-8') as f:
            txt = f.read()
        self.assertNotIn('**{', txt, 'minja does not support ** dict unpacking')
        self.assertIn('reasoning_effort | int | string', txt)
        self.assertIn('｜DSML｜ calls>', txt)
        self.assertIn('｜DSML｜ invoke', txt)
        self.assertIn('<｜deepseek_image｜>', txt)

    def test_build_fingerprint_deterministic_and_sensitive(self):
        fp1 = models.compute_build_fingerprint(VM_DIR)
        fp2 = models.compute_build_fingerprint(VM_DIR)
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64)
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, 'patches'))
            with open(os.path.join(td, 'build.sh'), 'w', encoding='utf-8') as f:
                f.write('echo a\n')
            with open(os.path.join(td, 'patches', 'series'), 'w', encoding='utf-8') as f:
                f.write('p1.py\n')
            with open(os.path.join(td, 'patches', 'p1.py'), 'w', encoding='utf-8') as f:
                f.write('# v1\n')
            h1 = models.compute_build_fingerprint(td)
            with open(os.path.join(td, 'patches', 'p1.py'), 'w', encoding='utf-8') as f:
                f.write('# v2\n')
            h2 = models.compute_build_fingerprint(td)
            self.assertNotEqual(h1, h2)

    def test_patches_series_intact_22_entries(self):
        with open(os.path.join(VM_DIR, 'patches', 'series'), 'r', encoding='utf-8') as f:
            lines = [
                l.strip()
                for l in f
                if l.strip() and not l.strip().startswith('#')
            ]
        self.assertEqual(len(lines), 22)


if __name__ == '__main__':
    unittest.main()
