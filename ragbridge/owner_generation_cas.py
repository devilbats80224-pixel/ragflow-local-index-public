"""Generic durable owner file-set CAS and recovery. No service, local path or credential."""
import hashlib,json,os,stat
from .owner_generation_guard import need,raw as stable,h

def pin(st):return (st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_size,st.st_mtime_ns)
def read(path,sha=None,private=False,cap=1048576):
    need(path.resolve()==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno());data=f.read(cap+1);b=os.fstat(f.fileno())
    need(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and a.st_nlink==1 and not a.st_mode&0o022 and (not private or stat.S_IMODE(a.st_mode)==0o600) and pin(a)==pin(b)==pin(path.lstat()) and 0<len(data)<=cap and (sha is None or h(data)==sha))
    return data

def classify_files(actual,old,new):
    need(set(actual)==set(old)==set(new))
    result={}
    for k,raw in actual.items():
        if raw==old[k]:result[k]='old'
        elif raw==new[k]:result[k]='new'
        else:raise ValueError('foreign rebind drift: hold without overwrite')
    return result

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def put_receipt(p,b):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
    sync_dir(p.parent)

def restore_prior(paths,old,new,nonce,authorize,record,expected_inodes,rollback_intents=None):
    # Exact only; preflight the whole set before altering even one member.
    need(authorize() is True);rollback_intents=rollback_intents or {}
    state=classify_files({k:read(p) for k,p in paths.items()},old,new)
    for k,p in paths.items():
        before=p.lstat();observed=(before.st_dev,before.st_ino)
        options=[expected_inodes[k][state[k]]]
        if state[k]=='old' and k in rollback_intents:options.append(rollback_intents[k]['restored_inode'])
        need(any(x is not None and observed==tuple(x) for x in options))
    for k in reversed(tuple(paths)):
        if state[k]=='old':continue
        p=paths[k];before=p.lstat();need(authorize() is True and read(p)==new[k] and pin(p.lstat())==pin(before) and (before.st_dev,before.st_ino)==tuple(expected_inodes[k]['new']))
        stage=p.with_name('.'+p.name+'.rollback-'+nonce)
        if k in rollback_intents:
            step=rollback_intents[k];ns=stage.lstat();need((ns.st_dev,ns.st_ino)==tuple(step['restored_inode']) and read(stage)==old[k])
        else:
            fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,stat.S_IMODE(before.st_mode))
            with os.fdopen(fd,'wb') as f:f.write(old[k]);f.flush();os.fsync(f.fileno())
            sync_dir(stage.parent);ns=stage.lstat();step={'before':h(new[k]),'after':h(old[k]),'from_inode':expected_inodes[k]['new'],'restored_inode':[ns.st_dev,ns.st_ino]}
            record(k+'.rollback-intent.json',stable(step));rollback_intents[k]=step
        need(authorize() is True and read(p)==new[k] and pin(p.lstat())==pin(before) and read(stage)==old[k] and (stage.lstat().st_dev,stage.lstat().st_ino)==tuple(step['restored_inode']))
        os.replace(stage,p);sync_dir(p.parent)
        need(read(p)==old[k] and (p.lstat().st_dev,p.lstat().st_ino)==tuple(step['restored_inode']));record(k+'.rollback-readback.json',stable({'sha':h(old[k]),'restored_inode':step['restored_inode']}))
    for k,p in paths.items():
        observed=(p.lstat().st_dev,p.lstat().st_ino);allowed=[expected_inodes[k]['old']]
        if k in rollback_intents:allowed.append(rollback_intents[k]['restored_inode'])
        need(read(p)==old[k] and any(observed==tuple(x) for x in allowed))
    return True

def recover_interrupted(paths,old,new,archive,nonce,authorize,record):
    intent=json.loads(read(archive/'intent.json',private=True));need(intent['before']=={k:h(v) for k,v in old.items()} and intent['after']=={k:h(v) for k,v in new.items()})
    inodes={k:{'old':intent['old_inodes'][k],'new':None} for k in paths}
    for k in paths:
        f=archive/(k+'.replace-intent.json')
        if f.exists():
            step=json.loads(read(f,private=True));need(step['old_inode']==inodes[k]['old'] and step['before']==h(old[k]) and step['after']==h(new[k]))
            inodes[k]['new']=step['new_inode']
    rollback={}
    for k in paths:
        f=archive/(k+'.rollback-intent.json')
        if f.exists():
            step=json.loads(read(f,private=True));need(step['before']==h(new[k]) and step['after']==h(old[k]) and step['from_inode']==inodes[k]['new'] and len(step['restored_inode'])==2);rollback[k]=step
            done=archive/(k+'.rollback-readback.json')
            if done.exists():need(json.loads(read(done,private=True))=={'sha':h(old[k]),'restored_inode':step['restored_inode']})
    return restore_prior(paths,old,new,nonce,authorize,record,inodes,rollback)
