import hashlib
import unittest

from ragbridge.active_citation import verify


class ActiveCitationTests(unittest.TestCase):
    def test_full_catalog_natural_query_and_fail_closed(self):
        dataset,old,new,other,foreign=(x*32 for x in 'abcde')
        original={old:b'old source',new:b'new source'}
        sha=lambda token: hashlib.sha256(original[token]).hexdigest()
        listed={'dataset':dataset,'before':[old,other],'after':[new,other]}
        calls=[]
        def retrieve(d, ids, query):
            calls.append((d,ids,query))
            return [{'dataset':d,'document':ids[0],'chunk':'chunk-'+ids[0]}]
        def check(get=retrieve, loader=lambda:listed, read=lambda d,x:original[x]):
            return verify(dataset,'What is the procedure?',old,new,sha(old),sha(new),
                          load_active=loader,retrieve=get,original=read)
        self.assertTrue(check())
        self.assertEqual(calls,[(dataset,(old,other),'What is the procedure?'),
                                (dataset,(new,other),'What is the procedure?')])
        self.assertFalse(check(lambda d,i,q:[{'dataset':foreign,'document':i[0],'chunk':'q'}]))
        self.assertFalse(check(lambda d,i,q:[{'dataset':d,'document':old,'chunk':'q'}]))
        self.assertFalse(check(lambda d,i,q:[{'dataset':d,'document':i[0],'chunk':'q'}]*2))
        self.assertFalse(check(loader=lambda:{**listed,'after':[new,new,other]}))
        self.assertFalse(check(read=lambda d,x:original[old]))
        catalogs=iter([listed,{**listed,'after':[new,other,foreign]}])
        self.assertFalse(check(loader=lambda:next(catalogs)))
