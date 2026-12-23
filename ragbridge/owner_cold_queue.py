"""Exact read-only task queue phase proof. Never create or consume a task."""
import json
STREAM="RAGFLOW_TASKS"
CONSUMER="RAGFLOW_CONSUMER"
PROBE_SOURCE=r"""import urllib.request,json
url='http://nats:8222/jsz?streams=true&consumers=true&config=true'
x=json.load(urllib.request.urlopen(url,timeout=3))
out={'streams':x['streams'],'consumers':x['consumers'],'messages':x['messages'],'details':[],'read_only':True}
for a in x.get('account_details',[]):
 for s in a.get('stream_detail',[]):
  cfg=s['config'];state=s['state'];cs=[]
  for c in s.get('consumer_detail',[]):
   cc=c['config'];cs.append({'name':c['name'],'filter_subject':cc['filter_subject'],'ack_policy':cc['ack_policy'],'pending':c['num_pending'],'ack_pending':c['num_ack_pending']})
  out['details'].append({'name':s['name'],'config':{k:cfg[k] for k in ('name','subjects','retention','storage')},'messages':state['messages'],'consumer_count':state['consumer_count'],'consumers':cs})
print(json.dumps(out))
"""
def require(ok):
    if not ok:raise ValueError("cold task queue identity held")
def validate(snapshot,*,phase):
    require(phase in ("before_app","after_app") and type(snapshot) is dict and set(snapshot)=={"streams","consumers","messages","details","read_only"} and snapshot["read_only"] is True and type(snapshot["streams"]) is int and snapshot["streams"]==1 and type(snapshot["messages"]) is int and snapshot["messages"]==0)
    n=snapshot["consumers"];require(type(n) is int and n in ((0,1) if phase=="before_app" else (1,)))
    details=snapshot["details"];require(type(details) is list and len(details)==1)
    stream=details[0];require(type(stream) is dict and set(stream)=={"name","config","messages","consumer_count","consumers"} and stream["name"]==STREAM and stream["config"]=={"name":STREAM,"subjects":["tasks.>"],"retention":"workqueue","storage":"file"} and type(stream["messages"]) is int and stream["messages"]==0 and type(stream["consumer_count"]) is int and stream["consumer_count"]==n)
    cs=stream["consumers"];require(type(cs) is list and len(cs)==n)
    for c in cs:
        require(type(c) is dict and c=={"name":CONSUMER,"filter_subject":"tasks.>","ack_policy":"explicit","pending":0,"ack_pending":0} and type(c["pending"]) is int and type(c["ack_pending"]) is int)
    return {"phase":phase,"stream":STREAM,"consumers":n,"messages":0,"tasks":[],"read_only":True}
def observe(run,*,phase):
    return validate(json.loads(run(PROBE_SOURCE)),phase=phase)
