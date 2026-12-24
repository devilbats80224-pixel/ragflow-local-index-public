"""Exact generated read-page grammar shared by approved OpenWiki adapters.

This is the request shape, not a page or source-ownership grant. The existing
formal reader must still establish current receipt membership before returning
a generated summary or extract, and remain the authority for native pages.
"""
import re

PAGE_PATTERN = r'^openwiki/(?:quickstart|(?:(?:summary|source-extract)-)?[0-9a-f]{16})\.md$'


def read_properties():
    return {
        'page': {'type': 'string', 'pattern': PAGE_PATTERN},
        'sections': {'type': 'array', 'minItems': 1, 'maxItems': 4,
                     'items': {'type': 'string', 'minLength': 1, 'maxLength': 200}},
    }


def read_arguments(arguments):
    if type(arguments) is not dict or set(arguments) != {'page', 'sections'}:
        raise ValueError('invalid read request')
    page = arguments['page']
    sections = arguments['sections']
    if type(page) is not str or not re.fullmatch(PAGE_PATTERN, page):
        raise ValueError('invalid read page')
    if type(sections) is not list or not 1 <= len(sections) <= 4 or any(
        type(x) is not str or not 1 <= len(x) <= 200 for x in sections
    ):
        raise ValueError('invalid read sections')
    return {'page': page, 'sections': sections.copy(), 'includeProvenance': True}
