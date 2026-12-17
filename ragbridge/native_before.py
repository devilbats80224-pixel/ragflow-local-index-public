"""Read-only citation preflight for one immutable accepted generation."""
from hashlib import sha256

from .append_facade import ID, SHA
from .scope import plan


def verify(dataset, generation, document, expected, question, *,
           load_catalog, recheck_seal, original, open_question):
    """Use a separately authorized owner-local scoped relay session.

    The adapters must authenticate the installed owner/dataset and immutable
    catalog; this function neither connects to nor modifies the formal reader.
    """
    if (not all(type(x) is str and ID.fullmatch(x) for x in (dataset,document))
            or not all(type(x) is str and SHA.fullmatch(x) for x in (generation,expected))
            or type(question) is not str):
        return False
    q=question.strip()
    if not 2<=len(q)<=240 or not q.isprintable():
        return False
    try:
        def sealed():
            ids=load_catalog(dataset,generation)
            if (type(ids) is not tuple or not 1<=len(ids)<=22
                    or any(type(x) is not str or not ID.fullmatch(x) for x in ids)
                    or len(ids)!=len(set(ids)) or document not in ids
                    or recheck_seal(dataset,generation,ids) is not True):
                raise ValueError("unsealed catalog")
            return ids

        def original_matches():
            raw=original(dataset,document)
            return type(raw) is bytes and 0<len(raw)<=1048576 and sha256(raw).hexdigest()==expected

        ids=sealed()
        if not original_matches():
            return False
        route='/api/v1/retrieval'
        payload={'question':q,'dataset_ids':[dataset],'document_ids':list(ids),
                 'page_size':16,'use_kg':False,'include_knowledge_compilation':False}
        if plan('POST',route,dataset,ids,payload,writer=False)!='retrieval':
            return False
        with open_question(dataset,q) as retrieve:
            hits=retrieve(route,payload)
        if type(hits) is not list or not 1<=len(hits)<=16:
            return False
        refs=set()
        expected_hit=False
        for hit in hits:
            if (type(hit) is not dict or set(hit)!={'dataset','document','chunk'}
                    or hit['dataset']!=dataset or hit['document'] not in ids
                    or type(hit['chunk']) is not str or not 1<=len(hit['chunk'])<=128
                    or not hit['chunk'].isprintable() or hit['chunk'] in refs):
                return False
            refs.add(hit['chunk'])
            expected_hit=expected_hit or hit['document']==document
        return expected_hit and original_matches() and sealed()==ids
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        return False
