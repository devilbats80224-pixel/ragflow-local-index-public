"""Owner-local socket loop for an already verified reader. Does not register or start a backend."""
import stat
from pathlib import Path

from . import local_socket


def _remove_owned_socket(path, identity):
    try:
        current = path.lstat()
    except FileNotFoundError:
        return
    if (stat.S_ISSOCK(current.st_mode) and
            (current.st_dev, current.st_ino) == identity):
        path.unlink(missing_ok=True)


def serve(path, reader, *, cancelled, ready=lambda: None):
    """Keep a private listener until stopped without reopening or replacing other entries."""
    if cancelled.is_set():
        return
    path = Path(path)
    with local_socket.create(path) as server:
        current = path.lstat()
        identity = current.st_dev, current.st_ino
        try:
            server.settimeout(0.1)
            ready()
            while not cancelled.is_set():
                try:
                    local_socket.accept_one(server, reader)
                except (OSError, ValueError, RecursionError):
                    # An abandoned or malformed local request is not a backend restart.
                    if server.fileno() == -1:
                        raise
        finally:
            _remove_owned_socket(path, identity)
