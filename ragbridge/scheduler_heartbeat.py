"""Bounded owner-local latest completed no-change tick, not a scheduler.

The existing controller invokes this only after a real verified no-change hash
comparison. No worker, timer, credential, source text, paths, or index write.
A stale lastTick remains visible: absence of a receipt is never a healthy tick.
"""
import fcntl
import hashlib
import json
import math
import os
import stat
import time
import uuid

_NAME='scheduler-heartbeat.json'
_INTERVAL=600

def _need(ok):
    if not ok: raise ValueError('scheduler heartbeat held')

def _number(value):
    return type(value) in (int,float) and 0<=value<=10**12 and math.isfinite(value)

def _owned_dir(s):
    return stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700

def _owned_file(s):
    return stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=512

def _pin(s):return (s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink)
def _dir_pin(s):return (s.st_dev,s.st_ino,s.st_uid,s.st_mode)
def _file_pin(s):return (*_pin(s),s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def _unique_object(pairs):
    out={}
    for key,val in pairs:
        _need(key not in out);out[key]=val
    return out

def _reject_constant(value):
    raise ValueError("scheduler heartbeat held")

def _read(fd):
    try:f=os.open(_NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    except FileNotFoundError:return None,None
    except OSError as e:raise ValueError('scheduler heartbeat held') from e
    try:
        s=os.fstat(f);_need(_owned_file(s));raw=os.read(f,513);_need(len(raw)==s.st_size and _file_pin(os.fstat(f))==_file_pin(s))
        value=json.loads(raw,object_pairs_hook=_unique_object,parse_constant=_reject_constant);_need(type(value) is dict and set(value)=={'lastTick','nextTick','sourceCount'} and _number(value['lastTick']) and _number(value['nextTick']) and value['nextTick']==value['lastTick']+_INTERVAL and type(value['sourceCount']) is int and 0<value['sourceCount']<=10000)
        return value,(*_file_pin(s),hashlib.sha256(raw).hexdigest())
    except (OSError,TypeError,KeyError) as e:raise ValueError('scheduler heartbeat held') from e
    finally:os.close(f)

class SchedulerHeartbeat:
    def __init__(self,directory,*,scope_size,clock=time.time):
        _need(type(scope_size) is int and 0<scope_size<=10000 and callable(clock));self.directory=os.fspath(directory);self.scope_size=scope_size;self.clock=clock
    def record_no_change(self,*,started_at,next_at,source_count,status,current=lambda:True):
        # A not-due/held/event pending tick cannot report success. This helper
        # records only explicit native-writes-zero no-change outcomes.
        _need(callable(current) and current() is True);now=self.clock();_need(all(_number(x) for x in (started_at,next_at,now)) and started_at<=now<next_at and next_at==started_at+_INTERVAL and type(source_count) is int and source_count==self.scope_size and type(status) is dict and set(status)=={'status','native_writes'} and status['status']=='no_change' and type(status['native_writes']) is int and status['native_writes']==0)
        value={'lastTick':started_at,'nextTick':next_at,'sourceCount':source_count};payload=(json.dumps(value,separators=(',',':'))+'\n').encode();fd=None;temp=None
        try:
            fd=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);s=os.fstat(fd);_need(_owned_dir(s));fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            def current_directory():return _dir_pin(os.stat(self.directory,follow_symlinks=False))==_dir_pin(s) and _dir_pin(os.fstat(fd))==_dir_pin(s)
            _need(current_directory());prior,pin=_read(fd)
            if prior is not None:_need(prior['sourceCount']==source_count and prior['lastTick']<started_at)
            temp='.heartbeat-'+uuid.uuid4().hex;f=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            try:
                _need(os.write(f,payload)==len(payload));os.fsync(f);_need(_owned_file(os.fstat(f)))
            finally:os.close(f)
            _need(current_directory() and _read(fd)==(prior,pin) and current() is True);now=self.clock();_need(_number(now) and started_at<=now<next_at);os.replace(temp,_NAME,src_dir_fd=fd,dst_dir_fd=fd);temp=None;os.fsync(fd)
            _need(current_directory() and _read(fd)[0]==value);return value.copy()
        except OSError as e:raise ValueError('scheduler heartbeat held') from e
        finally:
            if temp is not None and fd is not None:
                try:os.unlink(temp,dir_fd=fd)
                except FileNotFoundError:pass
            if fd is not None:os.close(fd)

def record_verified_no_change(heartbeat,*,dataset,graph,digests,curated,generation,native_graph,live_generation,owner_current,started_at,next_at,status):
    """Called by the same owner *after* its actual scheduled comparison.

    Reprove exact source snapshot against the independently accepted active
    native projection and current generation; never query a provider or
    accept an event continuation/hold as a completed no-change check.
    The callbacks must belong to the existing controller, not a client.
    """
    from .owner_event_lifecycle import curated_diff
    _need(type(heartbeat) is SchedulerHeartbeat and type(curated) is frozenset and len(curated)==heartbeat.scope_size and type(graph) is dict and type(digests) is dict and all(callable(f) for f in (native_graph,live_generation,owner_current)))
    _need(curated_diff(dataset,graph,digests,curated,generation=generation)=={'status':'no_change','events':()})
    expected={k:dict(v) for k,v in graph.items()};source=dict(digests)
    def current():
        return (owner_current() is True and live_generation()==generation and graph==expected and digests==source and native_graph()==expected)
    _need(current() is True)
    return heartbeat.record_no_change(started_at=started_at,next_at=next_at,source_count=len(curated),status=status,current=current)
