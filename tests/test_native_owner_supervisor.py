"""Local synthetic ownership/file contract; the separate native job uses stock."""
import hashlib, os, tempfile, unittest
from pathlib import Path
from ragbridge.native_owner_supervisor import OwnerHold, _protected_credential as protected_credential, same_label_lease, directory_identity, credential_identity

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

    def test_denied_authorization_never_enters_provider(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root).resolve()/'fixture';p.write_bytes(b'ragflow-FIXTUREONLY123456');p.chmod(0o600)
            with self.assertRaises(OwnerHold):
                with protected_credential(p,lambda:False):self.fail('denied provider entered')

if __name__=='__main__':unittest.main()
