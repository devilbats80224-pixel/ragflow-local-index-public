"""Candidate route switching boundary; no default implicit new route."""
ALLOWED_LEGACY=frozenset({'openwiki_read','openwiki_search'})
RAG='search_curated_memory'
def dispatch(message,legacy,new_reader,selection):
    if type(message) is not dict or message.get('jsonrpc')!='2.0':return legacy(message)
    if message.get('method')!='tools/call':return legacy(message)
    parameters=message.get('params')
    if type(parameters) is not dict or parameters.get('name')!=RAG:return legacy(message)
    # Route selection is in a private pinned config read by the caller; not accepted from any request.
    if selection=='legacy':return legacy(message)
    if selection=='approved-new':
        try:return new_reader(message)
        except Exception:
            return {'jsonrpc':'2.0','id':message.get('id'),'result':{'isError':True,'content':[{'type':'text','text':'新本機索引暫不可用。'}]}}
    return {'jsonrpc':'2.0','id':message.get('id'),'result':{'isError':True,'content':[{'type':'text','text':'查詢入口未通過驗證。'}]}}
