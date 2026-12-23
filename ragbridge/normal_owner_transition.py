"""Reusable exact owner transition guards; callers supply scoped authorization and stop capability."""
import json, os
from .owner_generation_cas import read, pin, put_receipt
from .owner_generation_guard import need, raw as stable, h
from .owned_cohort_recovery import ROLES, HASH as HEX64, validate_cohort_pins, _rows

def known_roles(pins, observed, known):
    validate_cohort_pins(pins)
    _rows(observed,pins)
    need(set(known)<=set(pins))
    for k,row in known.items():
        need(row==pins[k]|{"state":"running","instance":row.get("instance")} and isinstance(row.get("instance"),str) and HEX64.fullmatch(row["instance"]))
    need(all(row==pins[k]|{"state":"stopped","instance":None} or k in known and row==known[k] for k,row in observed.items()))

def stop_owned_subset(observe, stop_exact, transition, pins, known, owner):
    """Stop exact recorded running instances only; resume durable incomplete stop."""
    observed=observe();known_roles(pins,observed,known)
    for role in ROLES:
        stopped=pins[role]|{"state":"stopped","instance":None}
        need(observed[role]==stopped or role in known and observed[role]==known[role])
    for role in reversed(ROLES):
        stopped=pins[role]|{"state":"stopped","instance":None}
        point=transition/("stop-intent-"+role+".json");done=transition/("stop-readback-"+role+".json");snapshot=observe();known_roles(pins,snapshot,known);current=snapshot[role]
        need(owner() is True and (current==stopped or role in known and current==known[role]))
        if point.exists():
            stored=json.loads(read(point,private=True));need(stored["role"]==role and stored["target"]==stopped and stored["expected"]==known.get(role,stopped) and stored["observed"] in (stopped,known.get(role,stopped)))
        else:
            need(not done.exists());put_receipt(point,stable({"role":role,"observed":current,"expected":known.get(role,stopped),"target":stopped}))
        if done.exists():
            need(current==stopped and json.loads(read(done,private=True))==stopped);continue
        if current!=stopped:
            need(owner() is True);now=observe();known_roles(pins,now,known);need(now[role]==current==known[role])
            stop_exact(current["id"])
        after=observe();known_roles(pins,after,known);need(after[role]==stopped);put_receipt(done,stable(stopped))
    need(owner() is True and observe()=={k:x|{"state":"stopped","instance":None} for k,x in pins.items()})
    return True

def started_receipts(directory,nonce,pins,actual):
    """Read exact per-role ordered start receipts; unrecorded running instances are foreign."""
    validate_cohort_pins(pins);_rows(actual,pins)
    expected={k:x|{"state":"stopped","instance":None} for k,x in pins.items()}
    def receipt(phase):
        p=directory/("boot-"+h((nonce+":"+phase).encode())+".json")
        return json.loads(read(p,private=True)) if p.exists() else None
    initial=receipt("intent") if directory.is_dir() else None
    if initial is None:
        need(actual==expected);return {}
    need(initial=={"initial":expected});started={};known={};gap=False
    for role in ROLES:
        intent=receipt("intent-"+role);readback=receipt("readback-"+role)
        if intent is None:
            need(readback is None);gap=True;continue
        need(not gap and intent=={"started":started,"role":role})
        if readback is None:
            gap=True;continue
        obs=readback["observation"];instance=obs["instance"]
        need(isinstance(instance,str) and HEX64.fullmatch(instance) and obs==pins[role]|{"state":"running","instance":instance} and readback["started"]==started|{role:instance})
        started=readback["started"];known[role]=obs
    held=receipt("hold")
    if held is not None:
        need(held["started"]==started and held["write_enabled"] is False and (held["ambiguous_role"] is None or held["ambiguous_role"] in ROLES))
    need(all(actual[k]==expected[k] or k in known and actual[k]==known[k] for k in actual))
    return known

def descriptor_phase(path,stage,intent):
    """Exact prior or exact owned replacement only; no same-content inode adoption."""
    actual=list(pin(path.lstat()));sha=h(read(path,private=True));need(list(pin(path.lstat()))==actual)
    if (sha,actual)==(intent["old_sha"],intent["old_pin"]):
        need(stage.is_file() and h(read(stage,private=True))==intent["new_sha"] and list(pin(stage.lstat()))==intent["new_pin"])
        return "before_replace"
    if (sha,actual)==(intent["new_sha"],intent["new_pin"]):
        need(not os.path.lexists(stage));return "after_replace"
    raise ValueError("foreign descriptor inode held")


def prior_descriptor(stopped, prepared, observed_sha, observed_pin):
    """Never adopt a freshly observed same-byte descriptor as the prior inode."""
    need(stopped["prior_descriptor_sha"]==prepared["prior_descriptor_sha"]==observed_sha and stopped["prior_descriptor_pin"]==prepared["prior_descriptor_pin"]==list(observed_pin))
    return tuple(stopped["prior_descriptor_pin"])

def rollback_source_evidence(prior_registered, *, source_reviewed, cold_fixtures):
    """Source/fixture evidence is distinct from actual native fallback execution."""
    need(source_reviewed is True and isinstance(prior_registered,str) and HEX64.fullmatch(prior_registered) and tuple(cold_fixtures)==(22,23,30))
    return {"read_only_recovery_source_reviewed":True,"cold_fixture_physical":[22,23,30],"actual_prior_old22_registered":prior_registered,"actual_fallback_boot_tested":False,"actual_partial_native_recovery":False,"independent_source_reviewed":True}
def verify_rollback_source_evidence(value, prior_registered):
    expected=rollback_source_evidence(prior_registered,source_reviewed=True,cold_fixtures=(22,23,30))
    need(all(value.get(k)==v and type(value.get(k)) is type(v) for k,v in expected.items()))
    return True
