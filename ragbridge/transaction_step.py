"""Project one verified successor without replacing the full transaction truth."""
from .sequence import select,digest

def project(bound,final,active,*,attest,verify_completion):
    """Reuse independent ordering and receipts, reject stale active manifests.

    Caller must authenticate active and bind execution to this returned step.
    This never publishes an intermediate generation or authorizes a writer.
    """
    prior=dict(bound)
    def receipt(before,after,path,old,new):
        result=verify_completion(before,after,path,old,new)
        if result is True:prior[path]=new
        return result
    try:
        step=select(bound,final,attest,lambda x:x==digest(final),receipt)
        if step['state']!='eligible_single_append' or prior!=active:
            return None
        path=step['path']
        if prior.get(path)!=step['predecessor']:
            return None
        return {'active':prior,'target':prior|{path:step['target']},
                'pending_after_step':step['remaining_after_selected'],
                'sealed_generation':step['canonical_generation'],'switch':False}
    except (ValueError,TypeError,KeyError,RuntimeError,OSError):
        return None
