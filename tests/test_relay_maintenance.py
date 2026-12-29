import tempfile,unittest
from ragbridge.relay_maintenance import attachment_mode, RelayHeld, relay_client_args

class RelayMaintenance(unittest.TestCase):
    def test_one_attach_recovery_fails_closed(self):
        base=dict(state='running',open_stdin=True,stdin_once=True,tty=False,attach_stdin=True,attach_stdout=True)
        self.assertEqual(attachment_mode(base, prior_client_disconnected=True),'requires_original_relay_restart')
        self.assertEqual(attachment_mode(base, prior_client_disconnected=False),'attach_fresh_approved_instance')
        self.assertEqual(attachment_mode(base|{'stdin_once':False},prior_client_disconnected=True),'attach_running')
        with self.assertRaises(RelayHeld): attachment_mode(base,prior_client_disconnected=None)
        with self.assertRaises(RelayHeld): attachment_mode(base|{'tty':True},prior_client_disconnected=False)
    def test_sig_proxy_false_and_exact_relay(self):
        self.assertEqual(relay_client_args('a'*64),['attach','--sig-proxy=false','a'*64])
        with self.assertRaises(RelayHeld):relay_client_args('relay-name')
