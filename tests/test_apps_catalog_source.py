"""The 應用軟體 page (apps-catalog/) at source level: its scripts never parse HTML (package documents, labels and logs
are untrusted text), index.html loads every script, and the browser tests and CI cover every file."""
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / 'apps-catalog'
SPEC = importlib.util.spec_from_file_location('check_source_for_apps', ROOT / 'scripts/check_source.py')
check_source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_source)
BROWSER_TESTS = ('tests/apps-catalog.mjs', 'tests/apps-omnigent-settings.mjs', 'tests/apps-settings-v2.mjs')


class AppsCatalogSource(unittest.TestCase):
    def scripts(self):
        return sorted(path.name for path in CATALOG.glob('*.js'))

    def test_scripts_build_the_dom_with_text_only(self):
        for name in self.scripts():
            for number, line in enumerate((CATALOG / name).read_text(encoding='utf-8').splitlines(), 1):
                sink = check_source.HTML_SINKS.search(line)
                self.assertIsNone(sink, f'apps-catalog/{name}:{number}: {sink and sink.group(0)} parses HTML')
        # Links in package documents: only http(s) addresses become anchors, and only through safeUrl().
        markdown = (CATALOG / 'markdown.js').read_text(encoding='utf-8')
        self.assertIn("url.protocol === 'http:' || url.protocol === 'https:'", markdown)
        self.assertEqual(len(re.findall(r'\.href = ', markdown)), 1)

    def test_index_loads_every_script_before_the_page_script(self):
        page = (CATALOG / 'index.html').read_text(encoding='utf-8')
        loaded = re.findall(r'<script(?: defer)? src="([^"]+)"></script>', page)
        local = [name for name in loaded if not name.startswith('../')]
        self.assertEqual(sorted(local), self.scripts())
        self.assertEqual(local[-1], 'apps.js')
        self.assertLess(local.index('markdown.js'), local.index('app-docs.js'))
        self.assertLess(local.index('app-settings.js'), local.index('app-info.js'))
        self.assertNotIn('<script>', page)
        self.assertNotIn(' style=', page)

    def test_browser_tests_serve_and_ci_checks_every_page_file(self):
        served = sorted(path.name for path in CATALOG.iterdir() if path.suffix in ('.js', '.css', '.html'))
        for test in BROWSER_TESTS:
            text = (ROOT / test).read_text(encoding='utf-8')
            listed = re.search(r"\[('index\.html'[^\]]*)\]", text).group(1)
            self.assertEqual(sorted(re.findall(r"'([^']+)'", listed)), served, test)
        workflow = (ROOT / '.github/workflows/validate.yml').read_text(encoding='utf-8')
        for name in self.scripts():
            self.assertIn(f'node --check apps-catalog/{name}', workflow)
        for test in BROWSER_TESTS[1:]:
            self.assertIn(f'node --check {test}', workflow)
        brands = (ROOT / 'tests/brand-browser.mjs').read_text(encoding='utf-8')
        for test in BROWSER_TESTS:
            self.assertIn(f"'{Path(test).name}'", brands)


if __name__ == '__main__':
    unittest.main()
