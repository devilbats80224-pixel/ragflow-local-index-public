"""Synthetic owner-bound reader lifecycle, no document or external peer."""
import queue
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from ragbridge import local_socket, service


class ServiceTests(unittest.TestCase):
    def test_bad_frame_does_not_stop_later_read_and_shutdown_cleans(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'reader.sock'
            ready, errors = queue.Queue(), queue.Queue()
            cancelled = threading.Event()
            request = {'jsonrpc': '2.0', 'method': 'synthetic', 'id': 7}

            def worker():
                try:
                    service.serve(path, lambda data: {'id': data['id'], 'ok': True},
                                  cancelled=cancelled, ready=lambda: ready.put(True))
                except Exception as exc:
                    errors.put(type(exc).__name__)

            t = threading.Thread(target=worker, daemon=True)
            t.start()
            try:
                self.assertTrue(ready.get(timeout=3))
                with socket.socket(socket.AF_UNIX) as bad:
                    bad.connect(str(path))
                    bad.sendall(bytes(4))
                self.assertEqual(local_socket.call(path, request), {'id': 7, 'ok': True})
            finally:
                cancelled.set()
                t.join(3)
            self.assertFalse(t.is_alive())
            self.assertTrue(errors.empty())
            self.assertFalse(path.exists())

    def test_never_remove_replacement_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'reader.sock'
            stop = threading.Event()

            def replace():
                path.unlink()
                path.write_text('synthetic')
                stop.set()

            service.serve(path, lambda data: {}, cancelled=stop, ready=replace)
            self.assertEqual(path.read_text(), 'synthetic')

    def test_refuse_existing_path_and_preserve(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'reader.sock'
            path.write_text('synthetic')
            with self.assertRaises(PermissionError):
                service.serve(path, lambda data: {}, cancelled=threading.Event())
            self.assertEqual(path.read_text(), 'synthetic')

    def test_cancellation_before_start_does_not_bind_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'reader.sock'
            stop = threading.Event()
            stop.set()
            service.serve(path, lambda data: {}, cancelled=stop)
            self.assertFalse(path.exists())
