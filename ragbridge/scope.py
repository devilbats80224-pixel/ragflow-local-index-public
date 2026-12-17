"""Review only: explicit private dataset operation gate; no I/O."""
from urllib.parse import urlsplit, parse_qsl
import re
ID=r'[0-9a-f]{32}'
ASCII_PATH=re.compile(r'/[a-z0-9/_-]+')
class ScopeError(ValueError): pass

def plan(method, target, dataset, docs, payload=None, *, writer=False):
    if not re.fullmatch(ID,dataset) or not all(re.fullmatch(ID,d) for d in docs):raise ScopeError('identity')
    if not isinstance(target,str) or len(target)>256 or not target.isascii() or any(c.isspace() for c in target):raise ScopeError('path')
    u=urlsplit(target)
    if u.scheme or u.netloc or u.fragment or not ASCII_PATH.fullmatch(u.path):raise ScopeError('path')
    try:q=parse_qsl(u.query,keep_blank_values=True,strict_parsing=True,max_num_fields=3)
    except ValueError:raise ScopeError('params') from None
    d=dict(q)
    if len(d)!=len(q):raise ScopeError('duplicate_param')
    if any(not re.fullmatch(r'[1-9][0-9]{0,2}',v) for k,v in d.items() if k in ('page','page_size')):raise ScopeError('pagination')
    base='/api/v1/datasets/'+dataset
    if method=='GET' and payload is None:
        if u.path=='/api/v1/datasets' and d.get('id')==dataset and not set(d)-{'id','page','page_size'}:return 'metadata'
        if u.path==base+'/documents' and not set(d)-{'id','page','page_size'} and ('id' not in d or d['id'] in docs):return 'list'
        m=re.fullmatch(re.escape(base)+r'/documents/('+ID+r')(/chunks)?',u.path)
        if m and m[1] in docs and not set(d)-({'page','page_size'} if m[2] else set()):return 'chunks' if m[2] else 'original'
    if method=='POST' and not d:
        if u.path==base+'/documents' and writer and isinstance(payload,bytes) and 1<=len(payload)<=1048576:return 'upload'
        if u.path==base+'/chunks' and writer and isinstance(payload,dict) and set(payload)=={'document_ids'} and isinstance(payload['document_ids'],list) and len(payload['document_ids'])==1 and payload['document_ids'][0] in docs:return 'parse'
        if u.path=='/api/v1/retrieval' and isinstance(payload,dict) and (set(payload)=={'question','dataset_ids','document_ids','use_kg','include_knowledge_compilation'} or (set(payload)=={'question','dataset_ids','document_ids','use_kg','include_knowledge_compilation','page_size'} and type(payload['page_size']) is int and payload['page_size']==16)) and payload['dataset_ids']==[dataset] and isinstance(payload['document_ids'],list) and 1<=len(payload['document_ids'])<=22 and all(type(i) is str and re.fullmatch(ID,i) for i in payload['document_ids']) and len(payload['document_ids'])==len(set(payload['document_ids'])) and all(i in docs for i in payload['document_ids']) and payload['use_kg'] is False and payload['include_knowledge_compilation'] is False and isinstance(payload['question'],str) and 1<=len(payload['question'])<=240:return 'retrieval'
    raise ScopeError('operation')
