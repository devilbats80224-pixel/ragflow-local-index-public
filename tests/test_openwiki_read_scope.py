import re
import unittest

from ragbridge.openwiki_read_scope import PAGE_PATTERN, read_arguments, read_properties


class TestOpenWikiReadScope(unittest.TestCase):
    def test_exact_generated_source_extract_matches_search_reference(self):
        # Invented native page and a generated exact source-extract result.
        page = 'openwiki/source-extract-0123456789abcdef.md'
        anchor = 'source'
        old_registry = r'^openwiki/(?:quickstart|[0-9a-f]{16})\.md$'
        old_runtime = r'^openwiki/(?:quickstart|(?:summary-)?[0-9a-f]{16})\.md$'
        self.assertIsNone(re.fullmatch(old_registry, page))
        self.assertIsNone(re.fullmatch(old_runtime, page))
        self.assertEqual(read_properties()['page']['pattern'], PAGE_PATTERN)
        self.assertEqual(read_arguments({'page': page, 'sections': [anchor]}),
                         {'page': page, 'sections': [anchor], 'includeProvenance': True})

    def test_existing_native_and_model_summary_unchanged(self):
        for leaf in ('quickstart', '0123456789abcdef', 'summary-0123456789abcdef'):
            page = f'openwiki/{leaf}.md'
            self.assertEqual(read_arguments({'page': page, 'sections': ['source']})['page'], page)

    def test_no_path_or_request_scope_widening(self):
        bad = [
            '/openwiki/source-extract-0123456789abcdef.md',
            'openwiki/source-extract-0123456789abcdef.md\n',
            'openwiki/source-extract-0123456789abcdeF.md',
            'openwiki/source-extract-0123456789abcdef.md#source',
            'openwiki/source-extract-summary-0123456789abcdef.md',
            'openwiki/../source-extract-0123456789abcdef.md',
            'openwiki/foreign-0123456789abcdef.md',
            'openwiki/source-extract-0123456789abcdef.md/extra',
            'other/source-extract-0123456789abcdef.md',
        ]
        for page in bad:
            with self.subTest(page=page), self.assertRaises(ValueError):
                read_arguments({'page': page, 'sections': ['source']})

        valid = 'openwiki/source-extract-0123456789abcdef.md'
        for sections in ([], ['x'] * 5, [True], [''], ['x' * 201], 'source'):
            with self.assertRaises(ValueError):
                read_arguments({'page': valid, 'sections': sections})
        for key in ('root', 'workspace', 'wiki', 'includeProvenance'):
            with self.assertRaises(ValueError):
                read_arguments({'page': valid, 'sections': ['source'], key: 'foreign'})

    def test_fresh_schema_and_detached_arguments(self):
        first = read_properties()
        first['page']['pattern'] = '.*'
        self.assertEqual(read_properties()['page']['pattern'], PAGE_PATTERN)
        original = ['source']
        args = read_arguments({'page': 'openwiki/quickstart.md', 'sections': original})
        original.clear()
        self.assertEqual(args['sections'], ['source'])


if __name__ == '__main__':
    unittest.main()
