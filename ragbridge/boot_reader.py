"""Candidate boot/reader rebind mechanisms; no registration or process launch."""
import plistlib
import re
from pathlib import Path

from . import route_preflight as p, supervisor as s


def rebind(binding_pin, receipt_pin, expected_boot_nonce_sha256):
    """Accept only a newly and independently tested, same-generation owner socket.

    Controller generates a distinct non-logged challenge each service instance,
    obtains real citations and refusal, then supplies separately authenticated
    byte pins; old challenge pins must never be reused. Caller checks returned
    inode before AND after each request, with OS peer-UID enforcement.
    """
    binding=p._binding(p._pinned(binding_pin))
    proof=p._pinned(receipt_pin)
    if (not p._hash(expected_boot_nonce_sha256) or
            proof.pop('boot_nonce_sha256',None)!=expected_boot_nonce_sha256):
        raise s.Stop('live reader boot challenge not verified')
    identity=p._identity(binding)
    p._proof(proof,binding,identity)
    if p._identity(binding)!=identity or p._pinned(binding_pin)!=binding:
        raise s.Stop('candidate binding changed during rebind')
    return tuple(identity)


def launch_profile(directory, executable, executable_sha, generation_label, *,
                   boot_enabled=False, approve=None):
    """Return a generation-isolated launchd plist, disabled unless separately approved.

    Launching a backend does not make its endpoint trusted or update the launcher
    registry. Native success must establish a fresh rebind before wrapper use.
    """
    if type(generation_label) is not str or not re.fullmatch('[0-9a-f]{16}',generation_label):
        raise s.Stop('invalid dedicated boot label')
    if type(boot_enabled) is not bool:
        raise s.Stop('boot intent must be explicit')
    profile=plistlib.loads(s.launch_preview(directory,executable,executable_sha))
    profile['Label']='local.index.owner-reader.g-'+generation_label
    if boot_enabled:
        if approve is None or approve((profile['Label'],executable_sha)) is not True:
            raise s.Stop('independent owner boot approval required')
        if (s._sha(s._file(Path(executable),cap=64*1024*1024,executable=True))!=executable_sha):
            raise s.Stop('boot executable changed after approval')
        profile['RunAtLoad']=True
    return plistlib.dumps(profile)
