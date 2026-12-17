import hashlib
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from ragbridge import owner_append


class OwnerAppendTests(unittest.TestCase):
    def test_resume_then_exact_citation_without_switch(self):
        a,b,c=(x*32 for x in 'abc')
        old,new=b'old',b'new'
        h=lambda x:hashlib.sha256(x).hexdigest()
        before={'manual.md':h(old)}
        after={'manual.md':h(new)}
        calls=[]
        opts=dict(account_uid=os.getuid(),dataset=a,old_id=b,question='What is the rule?',
                  load_source=lambda _:new,authorization=None,connect=None,indexed_citation=None,
                  catalog=lambda:{'dataset':a,'before':[b],'after':[c]},
                  retrieve=lambda ds,scope,q:calls.append((ds,scope,q)) or
                    [{'dataset':ds,'document':scope[0],'chunk':scope[0]}],
                  original=lambda ds,doc:{b:old,c:new}[doc])
        with patch.object(owner_append,'LocalStock') as constructor, patch.object(owner_append.writer,'advance') as run:
            self.assertEqual(owner_append.advance(None,before,before,**opts)['status'],'no_change')
            constructor.assert_not_called()
            run.side_effect=[{'status':'stage_only','staged':[{'status':state}]}
                             for state in ['hold_upload_uncertain','verified_stage','verified_stage']]
            constructor.return_value.find_exact.return_value=[c]
            self.assertEqual(owner_append.advance(Path('/unopened'),before,after,**opts)['status'],'hold_upload_uncertain')
            self.assertEqual(calls,[])
            self.assertEqual(owner_append.advance(Path('/unopened'),before,after,**opts),
                             {'status':'verified_candidate_no_switch','switch':False})
            self.assertEqual(calls,[(a,(b,),'What is the rule?'),(a,(c,),'What is the rule?')])
            opts['retrieve']=lambda *_:[{'dataset':a,'document':b,'chunk':'old'}]
            self.assertEqual(owner_append.advance(Path('/unopened'),before,after,**opts)['status'],'hold_active_citation')
