"""Repository privacy & secret-leakage guard (also invoked by .git/hooks/pre-commit)."""
import os
import re
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FORBIDDEN_PATHS = (
    re.compile(r'(^|/)state(/|$)'),
    re.compile(r'(^|/)\.env$'),
    re.compile(r'(^|/)desktop/\.venv(/|$)'),
    re.compile(r'(^|/)DESIGN\.md$'),
    re.compile(r'(^|/)AGENTS\.md$'),
    re.compile(r'\.bundle$'),
    re.compile(r'(^|/)__pycache__(/|$)'),
)

SECRET_PATTERNS = (
    ('API key', re.compile(r'\bsk-ds41-[0-9a-fA-F]{32,}\b')),
    ('Admin key', re.compile(r'\badm-ds41-[0-9a-fA-F]{32,}\b')),
    ('HF token', re.compile(r'\bhf_[A-Za-z0-9]{20,}\b')),
    ('GitHub token', re.compile(r'\bgh[opsu]_[A-Za-z0-9]{16,}\b')),
    ('Private key', re.compile(r'BEGIN [A-Z0-9 ]*PRIVATE KEY')),
)

LOCAL_PATH_PATTERNS = (
    ('Hardcoded Colab path', re.compile(r'[Dd]:[\\/]{1,2}Colab')),
    ('Hardcoded Project path', re.compile(r'[Dd]:[\\/]{1,2}Project')),
    ('Hardcoded DeepSeekHarness path', re.compile(r'[Dd]:[\\/]{1,2}DeepSeekHarness')),
    ('Hardcoded PythonEnv', re.compile(r'PythonEnv', re.IGNORECASE)),
    ('Hardcoded user home', re.compile(r'[Cc]:[\\/]{1,2}Users[\\/]{1,2}Administrator', re.IGNORECASE)),
)

EMAIL_RE = re.compile(r'[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})')
ALLOWED_EMAIL_DOMAINS = ('example.com', 'users.noreply.github.com')
BINARY_EXTS = ('.ico', '.png', '.jpg', '.jpeg', '.webp', '.gif', '.mp4', '.tgz', '.gz', '.zip')


def _tracked_files():
    out = subprocess.check_output(['git', '-C', ROOT, 'ls-files'], text=True, encoding='utf-8')
    return [line.strip() for line in out.splitlines() if line.strip()]


class TestPrivacyHygiene(unittest.TestCase):
    def test_no_forbidden_paths_tracked(self):
        hits = []
        for path in _tracked_files():
            norm = path.replace('\\', '/')
            for rx in FORBIDDEN_PATHS:
                if rx.search(norm):
                    hits.append(norm)
                    break
        self.assertEqual(hits, [], 'Forbidden paths tracked in git: %s' % hits)

    def test_no_secrets_local_paths_or_personal_emails(self):
        violations = []
        for rel in _tracked_files():
            norm = rel.replace('\\', '/')
            if norm.startswith('vm/patches/') or norm.lower().endswith(BINARY_EXTS):
                continue
            if norm == 'tests/test_privacy_hygiene.py':
                continue
            full = os.path.join(ROOT, rel)
            if not os.path.isfile(full):
                continue
            with open(full, 'r', encoding='utf-8', errors='replace') as f:
                text = f.read()
            for label, rx in SECRET_PATTERNS:
                m = rx.search(text)
                if m:
                    violations.append('%s in %s: %s' % (label, norm, m.group(0)[:20] + '...'))
            if not norm.startswith('tests/'):
                for label, rx in LOCAL_PATH_PATTERNS:
                    m = rx.search(text)
                    if m:
                        violations.append('%s in %s: %s' % (label, norm, m.group(0)))
                for m in EMAIL_RE.finditer(text):
                    dom = m.group(1).lower()
                    if not any(dom == d or dom.endswith('.' + d) for d in ALLOWED_EMAIL_DOMAINS):
                        violations.append('Personal email domain in %s: %s' % (norm, m.group(0)))
        self.assertEqual(violations, [], 'Privacy hygiene violations:\n' + '\n'.join(violations))


if __name__ == '__main__':
    unittest.main()
