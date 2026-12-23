import hashlib
import unittest
from ragbridge.owner_markdown_fence_scope import augment_scope, fence_language_projection, bounded_denial_reason, guarded_parse_scope

h=lambda v:hashlib.sha256(v).hexdigest()
MODEL='local-embedding'
SOURCE=b'Previous exact source 123\n\n```sh\ncommand --count 456\n```\n\nNext exact source 789\n'
def payload(*items):return {'model':MODEL,'input':list(items),'dimensions':1024}
def prior(x):
    compact=lambda v:''.join(c for c in v if c.isalnum())
    return x['model']==MODEL and all(len(compact(v))>=4 and compact(v) in compact(SOURCE.decode()) for v in x['input'])
def make(raw=SOURCE,sha=None):
    return augment_scope(raw,sha or h(raw),model=MODEL,legacy=prior)
class Tests(unittest.TestCase):
    def test_red_exact_parser_language_only_boundary(self):
        candidate='Previous exact source 123\ncommand --count 456'
        self.assertFalse(prior(payload(candidate)))
        self.assertTrue(make()(payload(candidate)))
        self.assertEqual(fence_language_projection(SOURCE),SOURCE.replace(b'```sh\n',b'```\n'))
        self.assertTrue(make()(payload('command --count 456\nNext exact source 789')))
    def test_fail_closed_altered_foreign_or_short(self):
        gate=make()
        for v in ('23\ncommand --count 456','Previous exact source 123\ncommand --count 45','Previous exact source 23\ncommand --count 456','Previous exact source 123\ncommand --count -456','Previous exact source 123\ncommand --count 45.6','Previous exact source 123\ncommand --count 4 56','Previous exact source 124\ncommand --count 456','Previous exact source 123\ncommand --count 457','Previous exact source 123\nforeign --count 456','Previous exact source 123\ncommand --count 456\nnot in source','999','456'):
            self.assertFalse(gate(payload(v)),v)
        self.assertFalse(gate(payload('Previous exact source 123\ncommand --count 456','foreign')))
        self.assertFalse(gate({'model':'other','input':['Previous exact source 123\ncommand --count 456']}))
        self.assertFalse(gate({'model':MODEL,'input':['Previous exact source 123\ncommand --count 456'],'dimensions':1}))
        self.assertFalse(gate(payload(*(['command --count 456']*17))))
        with self.assertRaises(ValueError):make(sha='0'*64)
    def test_unpaired_nested_or_nonlanguage_not_projected(self):
        for raw in (b'prior\n\n```sh\nbody 456\n',b'prior\n\n```sh --other\nbody\n```\n',b'prior\n\n```sh\nbody\n~~~\n',b'prior\n    ```sh\n    body\n    ```\n',b'prior\n```sh\nbody\n```\n',b'prior\n\n~~~txt\n```sh\nbody\n```\n~~~\n',b'prior\n\n<!--\n\n```sh\nbody\n```\n-->\n',b'prior\n\n<div>\n\n```sh\nbody\n```\n</div>\n'):
            self.assertEqual(fence_language_projection(raw),raw)
    def test_projection_does_not_replace_prior_denial_of_unchanged_text(self):
        gate=augment_scope(SOURCE,h(SOURCE),model=MODEL,legacy=lambda _:False)
        self.assertFalse(gate(payload('command --count 456')))
        # New scope must involve the exact omission, not an arbitrary source substring.
        self.assertTrue(gate(payload('Previous exact source 123\ncommand --count 456')))
        long=b'prior\n\n'+b'`'*17+b'txt\n```sh\nbody\n```\n'+b'`'*17+b'\n'
        self.assertEqual(fence_language_projection(long),long)
    def test_exact_inline_leaf_and_top_level_block_join(self):
        raw='### Public heading\n\nBefore `value1`、`value2`、`value3`, exact source 123\n\n```sh\ncommand --count 456\nkeep `literal` and -12.5\n```\n\nAfter exact source 789，\n'.encode()
        candidate='### Public heading\nBefore value1、value2、value3, exact source 123\ncommand --count 456\nkeep `literal` and -12.5\nAfter exact source 789，'
        legacy=lambda _:False
        gate=augment_scope(raw,h(raw),model=MODEL,legacy=legacy)
        self.assertTrue(gate(payload(candidate)))
        for altered in (
            candidate.replace('value1、value2','value2、value1'),
            candidate.replace('value1、value2','value1，value2'),
            candidate.replace('value1','value'),
            candidate.replace('count 456','count 45'),
            candidate.replace('count 456','count -456'),
            candidate.replace('-12.5','12.5'),
            candidate.replace('-12.5','-1.25'),
            candidate.replace('`literal`','literal'),
            candidate.replace('value1、value2','value1、foreign'),
            candidate.replace('command --count','command -count'),
            candidate.replace('exact source 123','exact source 12 3'),
            candidate.replace('After exact source 789，','After exact source 789'),
            candidate[1:],candidate[:-1],
        ):
            self.assertFalse(gate(payload(altered)),repr(altered))
        # Still does not turn an inline-code-only change into authority.
        self.assertFalse(gate(payload('Before value1、value2、value3, exact source 123')))
    def test_inline_ambiguous_non_top_level_remains_literal(self):
        for line in ('Before `unpaired','Before ``value``',r'Before \ `escaped`','    Before `indented`','> Before `quoted`','Before ` edge `','Before `one` and `unclosed','- Before `value`','1. Before `value`','### Heading `value`','Before `value`\n---','- list start\nBefore `value`','  - list start\nBefore `value`','   1. list start\nBefore `value`','  > quote start\nBefore `value`','Before `value`\n  ---'):
            raw=(line+'\n\n```sh\ncommand --count 456\n```\n').encode()
            candidate=line.replace('`','')+'\ncommand --count 456'
            gate=augment_scope(raw,h(raw),model=MODEL,legacy=lambda _:False)
            self.assertFalse(gate(payload(candidate)),line)

    def test_diagnostic_no_raw_payload(self):
        x=payload('private arbitrary content')
        for reason in ('queue_scope','source_projection','queue_observation_error','source_observation_error','authority_or_epoch','native_response'):
            d=bounded_denial_reason(reason,x)
            self.assertEqual(set(d),{'reason','payload_sha','input_count'})
            self.assertEqual(d['reason'],reason)
            self.assertEqual(d['input_count'],1)
            self.assertNotIn('private',str(d))
        with self.assertRaises(ValueError):bounded_denial_reason('raw private arbitrary content',x)

    def test_actual_gate_reason_and_no_authority_weakening(self):
        calls=[];receipts=[]
        q=[False];source=[True]
        gate=guarded_parse_scope(queue_check=lambda:q[0],source_predicate=lambda p:calls.append(p) or source[0],record_denial=receipts.append)
        x=payload('private content')
        self.assertFalse(gate(x));self.assertFalse(gate(x))
        self.assertFalse(calls);self.assertEqual(len(receipts),1);self.assertEqual(receipts[0]['reason'],'queue_scope')
        q[0]=True;source[0]=False
        self.assertFalse(gate(x));self.assertEqual(receipts[-1]['reason'],'source_projection')
        source[0]=True;self.assertTrue(gate(x))
        q[0]=False;self.assertFalse(gate(x))
        self.assertEqual(len(receipts),2)
        self.assertTrue(all('private content' not in str(x) for x in receipts))
