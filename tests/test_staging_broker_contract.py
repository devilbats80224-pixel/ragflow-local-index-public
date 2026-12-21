import hashlib
import importlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

FORMAL = 'a'*32
LEGACY = 'b'*32
NEW = 'c'*32
DOC = 'd'*32
ROW = b'Synthetic document'
NAME = 'verify-one-opaque-dataset'
BASE = 1000
CAP = 512 * 1000 * 1000
APPROVAL = {'instance':'1'*64,'name':NAME, 'excluded':[FORMAL, LEGACY],
            'growth_cap':CAP, 'seed':{f'{i:03d}':hashlib.sha256(ROW).hexdigest() for i in range(1, 23)}}
PIN = hashlib.sha256(json.dumps(APPROVAL, sort_keys=True, separators=(',', ':'),
                                ensure_ascii=False).encode()).hexdigest()


class StagingBrokerContract(unittest.TestCase):
    def setUp(self):
        try:
            gate = importlib.import_module('ragbridge.staging_broker')
        except ModuleNotFoundError as e:
            if e.name != 'ragbridge.staging_broker':
                raise
            self.fail('owner-local staging gate is absent; no safe fixed-create/bind API exists')
        self.gate = gate
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.usage = mock.Mock(return_value=BASE)
        self.attest = mock.Mock(side_effect=lambda q: q.copy())
        self.native = mock.Mock(side_effect=self.response)

    @staticmethod
    def response(op, args):
        if op == 'fixed_name_lookup':
            return []
        if op == 'create_private':
            return {'dataset':NEW, 'name':NAME,'private':True}
        if op == 'exact_metadata':
            return {'dataset':NEW,'name':NAME,'private':True,'documents':0}
        if op == 'seed_exact':
            return {'dataset':NEW,'document':DOC}
        if op == 'seed_original_exact':
            return ROW
        if op == 'seed_parse_exact':
            return {**args, 'accepted': True}
        if op == 'seed_parse_status':
            return {**args, 'status': 'COMPLETED', 'chunks': 1}
        raise AssertionError(f'unapproved provider op {op}')

    def broker(self):
        return self.gate.Broker(APPROVAL.copy(), PIN, self.path,
                                native=self.native, attest=self.attest,
                                usage_bytes=self.usage)

    def calls(self, op):
        return [x for x in self.native.call_args_list if x.args[0] == op]

    def expect_hold(self, fn, *a):
        with self.assertRaises(self.gate.Held):
            fn(*a)

    def test_once_create_uses_only_fixed_private_name_and_server_returned_uuid(self):
        b = self.broker()
        self.assertEqual(b.create(),NEW)
        self.assertEqual(self.calls('create_private')[0].args[1],{'name':NAME,'private':True})
        self.assertEqual(self.calls('exact_metadata')[0].args[1],{'dataset':NEW})
        self.expect_hold(b.create)
        self.assertEqual(len(self.calls('create_private')),1)

    def test_existing_same_name_never_reused_or_created(self):
        self.native.side_effect = lambda op, args: [{'dataset':NEW}] if op=='fixed_name_lookup' else self.response(op,args)
        self.expect_hold(self.broker().create)
        self.assertFalse(self.calls('create_private'))

    def test_confused_deputy_returned_existing_uuid_rejects_before_existing_target_readback(self):
        self.native.side_effect = lambda op,args: {'dataset':FORMAL,'name':NAME,'private':True} if op=='create_private' else self.response(op,args)
        self.expect_hold(self.broker().create)
        self.assertFalse(self.calls('exact_metadata'))
        self.assertFalse(self.calls('seed_exact'))

    def test_timeout_after_create_latches_durably_across_reopen(self):
        def uncertain(op,args):
            if op=='create_private':
                raise TimeoutError
            return self.response(op,args)
        self.native.side_effect=uncertain
        self.expect_hold(self.broker().create)
        self.expect_hold(self.broker().create)
        self.assertEqual(len(self.calls('create_private')),1)

    def test_resource_cap_refuses_before_upload_and_continues_to_hold(self):
        b=self.broker()
        self.assertEqual(b.create(),NEW)
        self.usage.return_value=BASE+CAP+1
        self.expect_hold(b.seed,NEW,'001',ROW)
        self.expect_hold(b.seed,NEW,'001',ROW)
        self.assertFalse(self.calls('seed_exact'))

    def test_wrong_dataset_or_hash_are_rejected_before_native_side_effect(self):
        b=self.broker()
        self.assertEqual(b.create(),NEW)
        self.expect_hold(b.seed,LEGACY,'001',ROW)
        self.expect_hold(b.seed,NEW,'001',ROW+b'bad')
        self.assertFalse(self.calls('seed_exact'))

    def test_no_generic_http_delete_prune_switch_or_select(self):
        b=self.broker()
        self.assertEqual(b.create(),NEW)
        for name in ['request','delete','prune','switch','select','exec','authorization']:
            self.assertFalse(hasattr(b,name),name)
        self.assertEqual({x.args[0] for x in self.native.call_args_list},
                         {'fixed_name_lookup','create_private','exact_metadata'})

    def test_missing_owner_attestation_causes_zero_native_calls(self):
        self.attest.side_effect=lambda _q: None
        self.expect_hold(self.broker().create)
        self.native.assert_not_called()


    def test_exact_original_and_positive_parse_required_to_finish_seed(self):
        b = self.broker()
        b.create()
        self.assertEqual(b.seed(NEW, '001', ROW), DOC)
        self.assertEqual(b.verify_seed(NEW, '001')['status'], 'seed_ready')
        self.assertEqual(len(self.calls('seed_parse_exact')), 1)
        self.expect_hold(b.seed, NEW, '001', ROW)
        self.expect_hold(b.verify_seed, NEW, '001')

    def test_all_22_independent_originals_and_parses_before_seed_complete(self):
        by_id = {}
        def provider(op, args):
            if op == 'seed_exact':
                doc = f"{int(args['slot']):032x}"
                by_id[doc] = args['body']
                return {'dataset':NEW,'document':doc}
            if op == 'seed_original_exact':
                return by_id[args['document']]
            return self.response(op, args)
        self.native.side_effect = provider
        b = self.broker()
        b.create()
        for i in range(1, 23):
            slot = f'{i:03d}'
            b.seed(NEW, slot, ROW)
            self.assertEqual(b.verify_seed(NEW,slot)['status'],
                             'seed_complete' if i == 22 else 'seed_ready')
        self.assertEqual(len(self.calls('seed_parse_exact')), 22)

    def test_wrong_native_original_never_calls_parser(self):
        b = self.broker()
        b.create()
        b.seed(NEW, '001', ROW)
        self.native.side_effect = lambda op,args: b'wrong' if op=='seed_original_exact' else self.response(op,args)
        self.expect_hold(b.verify_seed, NEW, '001')
        self.assertFalse(self.calls('seed_parse_exact'))

    def test_after_lost_parse_ack_restart_never_replays(self):
        b = self.broker()
        b.create()
        b.seed(NEW, '001', ROW)
        def uncertain(op,args):
            if op == 'seed_parse_exact':
                raise TimeoutError
            return self.response(op,args)
        self.native.side_effect = uncertain
        self.expect_hold(b.verify_seed, NEW, '001')
        self.expect_hold(self.broker().verify_seed, NEW, '001')
        self.assertEqual(len(self.calls('seed_parse_exact')), 1)

    def test_pending_parse_can_be_read_again_without_post(self):
        b = self.broker()
        b.create()
        b.seed(NEW, '001', ROW)
        self.native.side_effect = lambda op,args: {**args,'status':'RUNNING'} if op=='seed_parse_status' else self.response(op,args)
        self.assertEqual(b.verify_seed(NEW,'001')['status'],'parse_pending')
        self.native.side_effect = self.response
        self.assertEqual(self.broker().verify_seed(NEW,'001')['status'],'seed_ready')
        self.assertEqual(len(self.calls('seed_parse_exact')), 1)

    def test_unauthorized_reader_cannot_arm_parser(self):
        b = self.broker()
        b.create()
        b.seed(NEW,'001',ROW)
        self.attest.side_effect=lambda request: None if request['operation']=='seed_parse_status' else request
        self.expect_hold(b.verify_seed, NEW, '001')
        self.assertFalse(self.calls('seed_parse_exact'))

    def test_uncertain_upload_ack_burns_row_intent(self):
        b = self.broker()
        b.create()
        def uncertain(op,args):
            if op == 'seed_exact':
                raise TimeoutError
            return self.response(op,args)
        self.native.side_effect = uncertain
        self.expect_hold(b.seed, NEW, '001', ROW)
        self.expect_hold(self.broker().seed, NEW, '001', ROW)
        self.assertEqual(len(self.calls('seed_exact')), 1)


if __name__ == '__main__':
    unittest.main()
