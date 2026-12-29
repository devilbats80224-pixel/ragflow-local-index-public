"""Local synthetic ownership/file contract; the separate native job uses stock."""
import hashlib, os, tempfile, unittest, json
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
from ragbridge.native_owner_supervisor import OwnerHold, _protected_credential as protected_credential, same_label_lease, directory_identity, credential_identity, ReadOnlyOwnerSession

class OwnerSupervisorTests(unittest.TestCase):
    def test_exclusive_lease_and_release(self):
        with tempfile.TemporaryDirectory() as root:
            with same_label_lease(str(Path(root).resolve()),'fixture.reader') as valid:
                self.assertTrue(valid())
                with self.assertRaises(OwnerHold):
                    with same_label_lease(str(Path(root).resolve()),'fixture.reader'):
                        self.fail('second owner')
            self.assertFalse(valid())
            with same_label_lease(str(Path(root).resolve()),'fixture.reader') as current:
                self.assertTrue(current())

    def test_protected_file_never_adopts_symlink_or_broad_mode(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root).resolve()/'fixture';p.write_bytes(b'ragflow-FIXTUREONLY123456')
            p.chmod(0o644)
            with self.assertRaises(OwnerHold):
                with protected_credential(p,lambda:True):pass
            p.chmod(0o600)
            q=Path(root).resolve()/'link';q.symlink_to(p)
            with self.assertRaises(OwnerHold):
                with protected_credential(q,lambda:True):pass
            with protected_credential(p,lambda:True) as read:
                self.assertEqual(hashlib.sha256(read().encode()).digest(),hashlib.sha256(p.read_bytes()).digest())
            with self.assertRaises(OwnerHold):read()

    def test_original_credential_parent_may_be_readable_but_not_writable(self):
        with tempfile.TemporaryDirectory() as root:
            parent=Path(root).resolve();parent.chmod(0o755)
            p=parent/'fixture';p.write_bytes(b'ragflow-FIXTUREONLY123456');p.chmod(0o600)
            keypin=credential_identity(p)
            with protected_credential(p,lambda:True,keypin) as read:self.assertTrue(read().startswith('ragflow-'))
            for mode in (0o757,0o775,0o777):
                parent.chmod(mode)
                with self.assertRaises(OwnerHold):credential_identity(p)
            parent.chmod(0o755)
            stat=parent.lstat();real_lstat=Path.lstat
            def foreign(obj):
                if obj==parent:return SimpleNamespace(st_mode=stat.st_mode,st_uid=os.getuid()+1,st_dev=stat.st_dev,st_ino=stat.st_ino)
                return real_lstat(obj)
            with patch.object(Path,'lstat',foreign):
                with self.assertRaises(OwnerHold):credential_identity(p)
            link=parent/'parent-link';link.symlink_to(parent)
            with self.assertRaises(OwnerHold):credential_identity(link/'fixture')
        with tempfile.TemporaryDirectory() as outer:
            r=Path(outer).resolve();parent=r/'original';parent.mkdir(mode=0o755);p=parent/'fixture';p.write_bytes(b'ragflow-FIXTUREONLY123456');p.chmod(0o600);keypin=credential_identity(p)
            parent.rename(r/'old');parent.mkdir(mode=0o755);p.write_bytes(b'ragflow-FIXTUREONLY123456');p.chmod(0o600)
            with self.assertRaises(OwnerHold):
                with protected_credential(p,lambda:True,keypin):pass

    def test_current_attempt_pins_refuse_replaced_credential_or_other_directory(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as other:
            root=Path(root).resolve();other=Path(other).resolve()
            pin=directory_identity(root)
            with self.assertRaises(OwnerHold):
                with same_label_lease(str(other),'fixture.reader',pin):pass
            p=root/'fixture';p.write_bytes(b'ragflow-FIXTUREONLY123456');p.chmod(0o600)
            keypin=credential_identity(p)
            q=root/'replacement';q.write_bytes(b'ragflow-FIXTUREONLY123456');q.chmod(0o600);q.replace(p)
            with self.assertRaises(OwnerHold):
                with protected_credential(p,lambda:True,keypin):pass
            # A separately approved future attempt can supply the new current pin.
            with protected_credential(p,lambda:True,credential_identity(p)) as read:
                self.assertTrue(read().startswith('ragflow-'))

    def test_readonly_retrieval_rejects_foreign_document_before_native(self):
        active={f'n{i}.md':{'document':f'{i:032x}','digest':'a'*64} for i in range(1,23)}
        calls=[]; principal={'dataset':'b'*32}; stock=SimpleNamespace(principal=principal,checked_stock='c'*64,
            app='d'*64,_run=lambda argv,stdin,**kw: (calls.append((argv,stdin)) or b'{"code":0,"data":{"chunks":[]}}'))
        session=ReadOnlyOwnerSession(stock,lambda:'ragflow-FIXTUREONLY123456',lambda:True,principal,active,active)
        with self.assertRaises(OwnerHold):session.retrieve(principal['dataset'],['0'*32],'fixture query')
        self.assertFalse(calls)
        ids=sorted(x['document'] for x in active.values())
        with self.assertRaises(OwnerHold):session.retrieve(principal['dataset'],ids,'fixture query')
        self.assertFalse(calls)
        session._ready_ids=tuple(ids) # isolated transport-only seam; real stock must pass readiness
        self.assertEqual(session.retrieve(principal['dataset'],ids,'fixture query'),[])
        self.assertIn(b'/api/v1/retrieval',calls[0][1]);self.assertIn(b'POST',calls[0][1])

    def test_denied_authorization_never_enters_provider(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root).resolve()/'fixture';p.write_bytes(b'ragflow-FIXTUREONLY123456');p.chmod(0o600)
            with self.assertRaises(OwnerHold):
                with protected_credential(p,lambda:False):self.fail('denied provider entered')

if __name__=='__main__':unittest.main()
