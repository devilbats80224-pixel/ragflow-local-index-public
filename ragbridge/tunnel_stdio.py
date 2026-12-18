"""Opt-in, injectable loop for an existing owner-approved combined stdio server."""
import json

from .dispatch import dispatch

_PARSE_ERROR={'jsonrpc':'2.0','id':None,'error':{'code':-32700,'message':'Parse error'}}

def serve_stdio(source, sink, legacy, make_lookup, *, selection, line_limit=8192):
    """Run the existing line protocol without creating a listener or owner route.

    The installed controller supplies binary stdio, original combined callable,
    pinned selection and a factory for the approved native lookup adapter.
    Factory construction is lazy and must not derive authority from stdin.
    """
    if type(line_limit) is not int or not 1<=line_limit<=65536:
        raise ValueError('invalid pinned stdio limit')
    lookup=None

    def owner_read(message):
        nonlocal lookup
        if lookup is None:
            made=make_lookup()
            if not callable(made):
                raise ValueError('missing approved lookup')
            lookup=made
        return lookup(message)

    while raw:=source.readline(line_limit+1):
        if len(raw)>line_limit or not raw.endswith(b'\n'):
            return
        try:
            result=dispatch(json.loads(raw),legacy,owner_read,selection)
        except Exception:
            result=_PARSE_ERROR
        if result is not None:
            sink.write((json.dumps(result,ensure_ascii=False)+'\n').encode('utf-8'))
            sink.flush()
