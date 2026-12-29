"""Independently observe a real previously completed active read-only rehearsal.

No receipt is created here; no native data permission, credential access, service
registration, process stop or startup is provided. An actual new one-shot owner
and its independently reviewed plan must pin the completed standby evidence.
The original prior registered files are checked before the candidate publishes
its new peer. Historical metadata alone cannot authorize any operation.
"""
import hashlib,json,os,stat
from pathlib import Path
from .bounded_curated_factory import ScopeHold,need
from .mac_curated_authority import MacBoundedCuratedOwner
from .mac_owner_authority import LABEL,private_bytes,JournalPin
from .registered_peer_rebind import NAMES,pin,read,digest,change_peer


def sha(raw):return hashlib.sha256(raw).hexdigest()
def stable(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()


def validate_rehearsal(plan,native,commit,evidence,*,plan_sha,native_sha,commit_sha,coordinator_sha):
    """Metadata consistency only, not an approval or native proof."""
    need(plan['scope']=='existing_read_only' and plan['writer_enabled'] is False and native['writer_enabled'] is False and evidence['writer_enabled'] is False)
    need(native['stock_originals']==evidence['stock_originals']==22 and native['physical_originals']==evidence['physical_originals']==plan['physical_count'] and native['native_citations']==evidence['native_citations']==2)
    need(commit['plan']==evidence['plan']==plan_sha and commit['receipt_sha256']==evidence['native_receipt_sha']==native_sha and evidence['install_commit_sha']==commit_sha and evidence['coordinator']==coordinator_sha)
    need(evidence['descriptor_pin']==commit['candidate_pin'] and evidence['peer']==native['socket']+[native['pid']] and evidence['helper_pid']==native['helper_pid'])
    need(evidence['six_roles_unchanged'] is True and evidence['same_relay_id'] is True)
    return True


class MacStandbyRehearsal:
    """Verify actual prior active rehearsal before the new reader rebind.

    The trusted owner process must already have real current OS-authenticated
    parent authority. No fixture mode or caller Boolean is accepted.
    """
    def __init__(self,authority):
        need(type(authority) is MacBoundedCuratedOwner and authority.current())
        self.authority=authority
        need(self.current())
    def current(self):
        try:
            a=self.authority;need(type(a) is MacBoundedCuratedOwner and a.current());p=a.plan
            manifest=a.bundle/'independent-active-rollback.json';raw=private_bytes(manifest);need(sha(raw)==p['independent_rollback_sha256'])
            pointer=json.loads(raw);need(type(pointer) is dict and set(pointer)=={'standby_bundle','standby_plan_sha256','coordinator_sha256','rehearsal_sha256'})
            b=Path(pointer['standby_bundle']);root=Path.home()/'MemoryHub/Obsidian/Qwen-RAGFlow-Pilot/recovery'
            z=b.lstat();need(b.parent==root and b.resolve()==b and b.name.startswith('normal-reader-maintenance-standby-') and stat.S_ISDIR(z.st_mode) and stat.S_IMODE(z.st_mode)==0o700 and z.st_uid==os.getuid())
            raw_prior=private_bytes(b/'plan.json');need(sha(raw_prior)==pointer['standby_plan_sha256']);prior=json.loads(raw_prior)
            need(prior['label']==LABEL and prior['scope']=='existing_read_only' and prior['writer_enabled'] is False)
            for field in ('initial_graph','active','retained','journal_root','journal_sha256','witness_source','witness_source_sha256','source_root','physical_count','owner_binding','cohort_plan'):
                need(p[field]==prior[field])
            path=Path(prior['receipt_path']);need(path.parent==b)
            native_raw=private_bytes(path);native=json.loads(native_raw);commit_raw=private_bytes(b/'install-committed.json');commit=json.loads(commit_raw)
            rehearsal_raw=private_bytes(b/'active-readonly-rehearsal.json');need(sha(rehearsal_raw)==pointer['rehearsal_sha256']);evidence=json.loads(rehearsal_raw)
            coordinator_sha=sha(private_bytes(b/'active_reader_handoff.py',8*1024*1024));need(coordinator_sha==pointer['coordinator_sha256'])
            need(validate_rehearsal(prior,native,commit,evidence,plan_sha=sha(raw_prior),native_sha=sha(native_raw),commit_sha=sha(commit_raw),coordinator_sha=coordinator_sha))
            need(evidence['archive_sha']==sha(stable(p['retained'])) and evidence['journal_sha']==p['journal_sha256'])
            need(evidence['descriptor_sha']==p['old_descriptor_sha256'] and evidence['descriptor_pin']==p['old_descriptor_pin'] and evidence['peer']==p['registered_previous_peer'])
            backup=Path.home()/'Library/LaunchAgents'/('.'+LABEL+'.rollback-'+a.sha)
            bz=backup.lstat();descriptor_pin=[bz.st_dev,bz.st_ino,bz.st_uid,stat.S_IMODE(bz.st_mode),bz.st_size,bz.st_mtime_ns]
            need(descriptor_pin==evidence['descriptor_pin'] and sha(private_bytes(backup))==evidence['descriptor_sha'])
            base=Path(p['registered_base']);need(base==Path(prior['registered_base']) and base.resolve()==base)
            current={k:read(base/n) for k,n in NAMES.items()};pins={k:{'sha':digest(current[k]),'pin':pin(base/n)} for k,n in NAMES.items()}
            need(pins==p['registered_expected'] and sha(stable(pins))==evidence['registered_sha'] and change_peer(current,evidence['peer'],*evidence['peer'])==current)
            need(JournalPin(Path(p['journal_root']),p['journal_sha256']).current() and a.current())
            return True
        except (OSError,ValueError,TypeError,KeyError,AttributeError):return False
