"""Source-only current reader projection and exact ordinary socket attestation.
No writer grant, listener or activation entry."""
import json,secrets
from ragbridge.owner_generation_guard import native_attested_citations
from internal_event_catalog import cold_restore,h,pack,need
class ColdReadOnly:
    def __init__(self,*,dataset,original,journal_root,native_rows,read_original,allocated_bytes=None,retry_pending=None,terminal_candidate=None,verify_quarantined=None,not_sent_candidate=None,repair_candidate=None,verify_repair_pending=None,verify_repair_native=None,verify_repair_promotion=None,verify_repair_failure=None):
        def receipt(graph,digest):return h(pack({p:x['sha256'] for p,x in graph.items()}))==digest
        self.result=cold_restore(dataset,original,journal_root,native_rows=native_rows,read_original=read_original,citation_verify=receipt,allocated_bytes=allocated_bytes,retry_pending=retry_pending,terminal_candidate=terminal_candidate,verify_quarantined=verify_quarantined,not_sent_candidate=not_sent_candidate,repair_candidate=repair_candidate,verify_repair_pending=verify_repair_pending,verify_repair_native=verify_repair_native,verify_repair_promotion=verify_repair_promotion,verify_repair_failure=verify_repair_failure)
        self._rows={}
        for p,x in self.result['active'].items():
            raw=read_original(x['id']);need(h(raw)==x['sha256'])
            self._rows[x['id']]=(p,x['sha256'],raw)
        need(len(self._rows)==22)
    def current_native_rows(self):return dict(self._rows)
    def current_graph(self):return {p:{'id':d,'sha256':sha} for d,(p,sha,_) in self._rows.items()}
    def ordinary(self,callback,request):
        if request.get('method')=='pokadot.owner.maintain_existing_eight':return {'jsonrpc':'2.0','id':request.get('id'),'result':{'status':'hold_historical_consumed_scope','written':False}}
        return callback(request)
    def projection_receipt(self):
        return {'state':self.result['state'],'physical':self.result['stats']['physical_count'],'held':self.result['state']=='held_readonly','active_graph_sha':h(pack(self.current_graph())),'stats':self.result['stats']}
    def write_guard(self,*_):return False
    def witnesses(self):return witnesses_from_rows(self.result['catalog'].original,self.current_native_rows())
    def verify_current(self,call):return native_attested_citations(self.current_graph(),self.witnesses(),call)
    def run_existing(self,*_):return {'status':'readonly_no_standing_scope','native_writes':0}

def witnesses_from_rows(original,rows):
    active={p:{'id':d,'sha256':sha} for d,(p,sha,_) in rows.items()}
    changed=sorted(p for p,x in active.items() if x!=original[p]);unchanged=sorted(set(active)-set(changed))
    selected=(changed[:1]+unchanged[:1]) if changed and unchanged else sorted(active)[:2]
    need(len(selected)==2);out=[]
    for path in selected:
        x=active[path];raw=rows[x['id']][2].decode()
        headings=[z.lstrip('# ').strip() for z in raw.splitlines() if z.startswith('#') and 2<=len(z.lstrip('# ').strip())<=240]
        need(headings);out.append({'query':headings[-1],'sha256':x['sha256']})
    return out
