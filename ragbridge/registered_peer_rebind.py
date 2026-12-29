"""Exact existing three read-side files only; durable original-inode CAS/rollback."""
import hashlib,json,os,re,stat
from pathlib import Path
from .owner_generation_cas import sync_dir,put_receipt

NAMES={'wrapper':'owner-g254-shadow-stdio-v1','baseline':'g254-daily-baseline-adaptation-plan.json','daily':'g254-daily-readonly-stage.py'}

def need(ok):
    if not ok:raise ValueError('registered peer file-set held')

def digest(raw):return hashlib.sha256(raw).hexdigest()
def stable(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def pin(p):
    z=p.lstat();need(stat.S_ISREG(z.st_mode) and z.st_uid==os.getuid() and z.st_nlink==1 and not z.st_mode&0o077)
    return [z.st_dev,z.st_ino,z.st_uid,stat.S_IMODE(z.st_mode),z.st_size,z.st_mtime_ns]
def read(p):
    before=pin(p);need(p.resolve()==p and 0<before[4]<=1048576)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:raw=f.read(1048577)
    need(len(raw)==before[4] and pin(p)==before);return raw

def change_peer(old,previous,device,inode,pid):
    need(set(old)==set(NAMES) and all(type(x) is int and x>0 for x in (device,inode,pid)))
    w,b,d=(old[k] for k in NAMES)
    anchor=rb'identity=\([0-9]+, [0-9]+\)\nexpected_peer_pid=[0-9]+'
    expected=('identity=(%d, %d)\nexpected_peer_pid=%d'%tuple(previous)).encode()
    need(re.findall(anchor,w)==[expected]);nw=w.replace(expected,('identity=(%d, %d)\nexpected_peer_pid=%d'%(device,inode,pid)).encode())
    ow=digest(w).encode();need(b.count(ow)==1);nb=b.replace(ow,digest(nw).encode())
    ob=digest(b).encode();need(d.count(ob)==1);nd=d.replace(ob,digest(nb).encode())
    compile(nw,'same-peer-wrapper','exec');compile(nd,'same-peer-daily','exec')
    return {'wrapper':nw,'baseline':nb,'daily':nd}


def apply(base,transaction,expected,previous,peer,authority):
    base=Path(base);transaction=Path(transaction);need(base.is_absolute() and base.resolve()==base and not os.path.lexists(transaction) and authority() is True)
    paths={k:base/v for k,v in NAMES.items()};old={k:read(p) for k,p in paths.items()}
    need(set(expected)==set(NAMES) and all(expected[k]=={'sha':digest(old[k]),'pin':pin(paths[k])} for k in NAMES))
    new=change_peer(old,previous,*peer);transaction.mkdir(mode=0o700)
    records={}
    for k,p in paths.items():
        suffix=transaction.name;backup=p.with_name('.'+p.name+'.prior-'+suffix);stage=p.with_name('.'+p.name+'.candidate-'+suffix)
        need(not os.path.lexists(backup) and not os.path.lexists(stage))
        fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,expected[k]['pin'][3])
        with os.fdopen(fd,'wb') as f:f.write(new[k]);f.flush();os.fsync(f.fileno())
        records[k]={'before':expected[k],'after':{'sha':digest(new[k]),'pin':pin(stage)}}
    put_receipt(transaction/'intent.json',stable(records));sync_dir(base)
    for k,p in paths.items():
        row=records[k];backup=p.with_name('.'+p.name+'.prior-'+transaction.name);stage=p.with_name('.'+p.name+'.candidate-'+transaction.name)
        need(authority() is True and {'sha':digest(read(p)),'pin':pin(p)}==row['before'] and {'sha':digest(read(stage)),'pin':pin(stage)}==row['after'])
        os.replace(p,backup);sync_dir(base);os.replace(stage,p);sync_dir(base)
        need({'sha':digest(read(p)),'pin':pin(p)}==row['after']);put_receipt(transaction/(k+'.readback.json'),stable(row['after']))
    return records


def rollback(base,transaction,expected):
    base=Path(base);transaction=Path(transaction)
    if not (transaction/'intent.json').exists():return True # all writes, if any, were unused candidate stages
    records=json.loads(read(transaction/'intent.json'));need(set(records)==set(NAMES) and all(records[k]['before']==expected[k] for k in NAMES))
    def value(p):return {'sha':digest(read(p)),'pin':pin(p)} if os.path.lexists(p) else None
    # Check the whole set before restoring any member, including the interrupted
    # rename gap. Foreign changes must not be overwritten.
    for k,n in NAMES.items():
        p=base/n;backup=p.with_name('.'+p.name+'.prior-'+transaction.name);stage=p.with_name('.'+p.name+'.candidate-'+transaction.name);row=records[k]
        actual,bak,stg=value(p),value(backup),value(stage)
        need((actual==row['before'] and bak is None and stg in (None,row['after'])) or
             (actual in (None,row['after']) and bak==row['before'] and stg in (None,row['after'])))
    for k,n in reversed(tuple(NAMES.items())):
        p=base/n;backup=p.with_name('.'+p.name+'.prior-'+transaction.name);stage=p.with_name('.'+p.name+'.candidate-'+transaction.name);row=records[k]
        if value(p)!=row['before']:
            need(value(backup)==row['before'] and value(p) in (None,row['after']));os.replace(backup,p);sync_dir(base)
        if os.path.lexists(stage):need(value(stage)==row['after']);stage.unlink();sync_dir(base)
        need(value(p)==row['before'])
    return True
