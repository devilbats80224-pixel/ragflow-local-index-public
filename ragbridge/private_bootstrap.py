"""Pure guards for staging a new separately named private local dataset."""
import ipaddress
import re

from .append_facade import ID
from .increment import plan
from .sequence import digest

def prepare(*,project,subnet,snapshots,sealed,used_projects,used_subnets,owner,old_dataset):
    try:
        if not re.fullmatch(r"ragflow-private-[a-z0-9]{4,32}",project):
            return None
        if project in used_projects or any(not ID.fullmatch(x) for x in (owner,old_dataset)):
            return None
        net=ipaddress.IPv4Network(subnet)
        if net.prefixlen!=28 or not net.subnet_of(ipaddress.IPv4Network("10.0.0.0/8")):
            return None
        if any(net.overlaps(ipaddress.IPv4Network(x)) for x in used_subnets):
            return None
        if snapshots!=sealed or plan(sealed,snapshots)["disposition"]!="no_change":
            return None
        return {"project":project,"network":project+"_internal","subnet":str(net),
                "owner":owner,"old_dataset":old_dataset,"permission":"me",
                "generation":digest(sealed),"sources":len(sealed)}
    except (ValueError,TypeError,KeyError):
        return None

def check_created(candidate,rows,docs):
    if type(candidate) is not dict or type(rows) is not list or len(rows)!=1 or docs!=[]:
        return False
    try:
        row=rows[0]
        doc=row["id"]
        return (type(doc) is str and ID.fullmatch(doc) is not None and doc!=candidate["old_dataset"]
                and row["name"]==candidate["project"] and row["permission"]==candidate["permission"]=="me"
                and row["tenant_id"]==candidate["owner"])
    except (KeyError,TypeError):
        return False
