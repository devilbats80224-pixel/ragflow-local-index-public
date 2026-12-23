"""Source-only narrowly matched Markdown fence projection for an existing embedding scope.

Stock Go Markdown parser's CodeBlock leaf emits body Literal/Content, not the
opening fence info. Never remove arbitrary words or accept synthesized text.
The existing per-item native/owner/queue gate remains an independent requirement.
"""
import hashlib
import json
import re

_OPEN=re.compile(rb'^[ ]{0,3}(`{3,}|~{3,})([^\r\n]*)\r?\n?$')
_LANG=re.compile(rb'[A-Za-z][A-Za-z0-9_+.-]{0,31}[ \t]*')
_REASONS=frozenset(('queue_scope','source_projection','queue_observation_error','source_observation_error','authority_or_epoch','native_response'))

def _normalized_lines(raw):
    return raw.replace(b'\r\n',b'\n').replace(b'\r',b'\n')

def _matched_fences(raw):
    if type(raw) is not bytes or not 10<=len(raw)<=1024**2:
        raise ValueError('source size')
    raw.decode('utf-8','strict')
    # Conservative: no new projection anywhere in documents with ambiguous
    # HTML block/comment/container syntax. Existing legacy scope is unchanged.
    if b'<!--' in raw or b'-->' in raw or re.search(rb'(?m)^ {0,3}<(?:[A-Za-z!?/])',raw):
        return ()
    lines=raw.splitlines(keepends=True);pending=None;matches=[]
    for i,line in enumerate(lines):
        m=_OPEN.fullmatch(line)
        if pending is not None:
            start,marker,info,eligible=pending
            if m and m[1][:1]==marker[:1] and len(m[1])>=len(marker) and not m[2].strip():
                if eligible and line.startswith(m[1]):matches.append((start,i,marker,info))
                pending=None
            continue
        if m and not (m[1][:1]==b'`' and b'`' in m[2]):
            eligible=(m[1][:1]==b'`' and line.startswith(m[1]) and len(m[1])<=16 and
                      (i==0 or not lines[i-1].strip()) and
                      bool(_LANG.fullmatch(m[2])) and bool(line.endswith(b'\n')))
            pending=(i,m[1],m[2],eligible)
    return tuple(matches)

def fence_language_projection(raw):
    """Remove only exact info string from complete top-level matched fences."""
    matches=_matched_fences(raw);lines=raw.splitlines(keepends=True)
    for start,_,marker,_ in matches:
        old=lines[start];end=b'\r\n' if old.endswith(b'\r\n') else b'\n'
        lines[start]=marker+end
    return b''.join(lines)

def _body_views(raw,matches):
    # Reproduce the parser's syntax-only opening/closing omission and native
    # adjacent block newline. Preserve EVERY content character (including
    # signs, punctuation, decimal separators, spaces INSIDE lines, and code).
    # The comparison baseline retains the source info token, so only a
    # candidate requiring its deletion gets new admission.
    lines=raw.splitlines(keepends=True)
    def view(keep_language):
        chunks=[];cursor=0
        for start,end,_,info in matches:
            chunks.append(_normalized_lines(b''.join(lines[cursor:start])).strip(b'\n'))
            if keep_language:chunks.append(info.strip())
            chunks.append(_normalized_lines(b''.join(lines[start+1:end])).strip(b'\n'))
            cursor=end+1
        chunks.append(_normalized_lines(b''.join(lines[cursor:])).strip(b'\n'))
        return b'\n'.join(x for x in chunks if x).decode('utf-8')
    return view(True),view(False)

def _inline_block_view(segment):
    # Only plain top-level Markdown lines. Preserve literal content inside
    # code, unmatched/escaped/multi-tick delimiters, containers and headings.
    # Stock walkLeaf(ast.Code) emits its Literal, not the enclosing ticks.
    lines=_normalized_lines(segment).split(b'\n')
    out=[];protected=[];pending=None;inline_ambiguous=False;container=False
    for i,line in enumerate(lines):
        fence=_OPEN.fullmatch(line)
        if pending is not None:
            out.append(line);protected.append(True)
            if fence and fence[1][:1]==pending[:1] and len(fence[1])>=len(pending) and not fence[2].strip():
                pending=None
            continue
        if fence:
            pending=fence[1];out.append(line);protected.append(True);continue
        ticks=line.count(b'`')
        if inline_ambiguous or ticks%2:
            inline_ambiguous=inline_ambiguous != bool(ticks%2)
            out.append(line);protected.append(True);continue
        if not line.strip():container=False
        if re.match(rb'^ {0,3}(?:[-+*][ \t]+|[0-9]{1,9}[.)][ \t]+|>)',line):container=True
        heading=bool(re.match(rb'^ {0,3}#{1,6}(?:[ \t]|$)',line)) or (i+1<len(lines) and bool(re.fullmatch(rb' {0,3}(?:=+|-+)[ \t]*',lines[i+1])))
        if container or line.startswith((b' ',b'\t',b'>',b'|')) or b'\\' in line or b'<' in line or b'``' in line or (heading and ticks):
            out.append(line);protected.append(True);continue
        # Exact single-tick closed spans without leading/trailing whitespace.
        # No text, punctuation or whitespace inside the code span is changed.
        if line.count(b'`') and line.count(b'`')%2==0:
            parts=line.split(b'`')
            if all(x and x==x.strip() for x in parts[1::2]):
                line=b''.join(parts)
        out.append(line);protected.append(False)
    # Blank lines between literal top-level blocks are parser separators,
    # not code body whitespace. Keep blanks adjacent to ambiguous containers.
    joined=[]
    for i,line in enumerate(out):
        if not line.strip() and i>0 and i+1<len(out) and not any(protected[i-1:i+2]) and out[i-1].strip() and out[i+1].strip() and not any(x.startswith((b' ',b'\t',b'>',b'|',b'```',b'~~~')) for x in (out[i-1],out[i+1])):
            continue
        joined.append(line)
    return b'\n'.join(joined)

def _inline_fence_views(raw,matches):
    lines=raw.splitlines(keepends=True)
    def view(keep_language):
        chunks=[];cursor=0
        for start,end,_,info in matches:
            chunks.append(_inline_block_view(b''.join(lines[cursor:start])).strip(b'\n'))
            if keep_language:chunks.append(info.strip())
            chunks.append(_normalized_lines(b''.join(lines[start+1:end])).strip(b'\n'))
            cursor=end+1
        chunks.append(_inline_block_view(b''.join(lines[cursor:])).strip(b'\n'))
        return b'\n'.join(x for x in chunks if x).decode('utf-8')
    return view(True),view(False)

def augment_scope(raw,sha,*,model,legacy):
    if (type(raw) is not bytes or not re.fullmatch('[0-9a-f]{64}',sha or '') or
        hashlib.sha256(raw).hexdigest()!=sha or type(model) is not str or not model or not callable(legacy)):
        raise ValueError('exact source scope binding')
    matches=_matched_fences(raw)
    original,projection=_body_views(raw,matches) if matches else (None,None)
    inline_original,inline_projection=_inline_fence_views(raw,matches) if matches else (None,None)
    def allow(payload):
        if (type(payload) is not dict or set(payload)-{'model','input','dimensions'} or
            payload.get('model')!=model or type(payload.get('dimensions',1024)) is not int or
            payload.get('dimensions',1024)!=1024 or type(payload.get('input')) is not list or
            not 1<=len(payload['input'])<=16 or
            any(type(v) is not str or not 1<=len(v)<=12000 for v in payload['input'])):
            return False
        if legacy(payload) is True:return True
        if projection is None:return False
        for value in payload['input']:
            if legacy({**payload,'input':[value]}) is True:continue
            candidate=_normalized_lines(value.encode('utf-8')).decode('utf-8').strip('\n')
            # Whole source lines only; never authorize a cut inside a numeric,
            # signed/decimal, identifier, code, or other lexical token.
            if len(candidate)<4:return False
            needle='\n'+candidate+'\n'
            if candidate not in original and needle in ('\n'+projection+'\n'):continue
            if candidate not in inline_original and needle in ('\n'+inline_projection+'\n'):continue
            return False
        return True
    return allow

def bounded_denial_reason(reason,payload):
    """Fixed technical category + hash/count, never source, URL or exception text."""
    if type(reason) is not str or reason not in _REASONS:
        raise ValueError('unrecognized denial reason')
    if type(payload) is not dict or type(payload.get('input')) is not list or len(payload['input'])>16:
        raise ValueError('invalid diagnostic input shape')
    data=json.dumps(payload,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    if len(data)>768000:raise ValueError('diagnostic payload bound')
    return {'reason':reason,'payload_sha':hashlib.sha256(data).hexdigest(),'input_count':len(payload['input'])}

def guarded_parse_scope(*,queue_check,source_predicate,record_denial):
    """Retain the exact queue check before each exact source predicate call."""
    if not all(callable(f) for f in (queue_check,source_predicate,record_denial)):
        raise ValueError('exact parse scope callbacks')
    recorded=set()
    def deny(reason,payload):
        if reason not in recorded:
            recorded.add(reason)
            try:record_denial(bounded_denial_reason(reason,payload))
            except (AssertionError,OSError,ValueError,TypeError,RuntimeError,KeyError):pass
        return False
    def allow(payload):
        try:owned=queue_check()
        except (AssertionError,OSError,ValueError,TypeError,RuntimeError,KeyError):
            return deny('queue_observation_error',payload)
        if owned is not True:return deny('queue_scope',payload)
        try:source=source_predicate(payload)
        except (AssertionError,OSError,ValueError,TypeError,RuntimeError,KeyError):
            return deny('source_observation_error',payload)
        if source is not True:return deny('source_projection',payload)
        return True
    return allow
