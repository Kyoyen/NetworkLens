import unittest
import urllib.error
from netlens.proxy_runtime import snapshot,loopback_endpoint,scalar

class ProxyRuntimeTests(unittest.TestCase):
 def test_selective_snapshot(self):
  replies={'/configs':{'mode':'rule','secret':'PRIVATE'},'/proxies':{'proxies':{'group':{'type':'Selector','now':'node','server':'PRIVATE'},'node':{'type':'ss','password':'PRIVATE'}}},'/connections':{'connections':[{'metadata':{'host':'example.com','sourceIP':'PRIVATE','destinationIP':'1.2.3.4'},'rule':'Domain','rulePayload':'example.com','chains':['node','group'],'request':'PRIVATE'}]}}
  calls=[]
  def fetch(endpoint,secret,path): calls.append(path);return replies[path]
  result=snapshot('Stash','http://127.0.0.1:9090','SECRET',fetch)
  self.assertEqual(result['mode'],'rule'); self.assertEqual(result['groups'][0]['selected'],'node');self.assertEqual(result['connections'][0]['chains'],['node','group'])
  self.assertNotIn('PRIVATE',str(result));self.assertNotIn('SECRET',str(result));self.assertEqual(set(calls),set(replies))
 def test_partial_and_auth_errors(self):
  def fetch(e,s,p):
   if p=='/configs':return {'mode':'direct'}
   raise urllib.error.HTTPError(e,401,'secret should not leak',None,None)
  r=snapshot('Stash','http://localhost:9090','SECRET',fetch)
  self.assertEqual(r['status'],'partial');self.assertIn('认证',r['errors'][0]['reason']);self.assertNotIn('secret should not leak',str(r))
 def test_only_loopback(self):
  for bad in ['evil.com:9090','http://user:pass@127.0.0.1:9090','https://127.0.0.1:9090','127.0.0.1:9090/evil','0.0.0.0:9090']:
   with self.assertRaises(ValueError):loopback_endpoint(bad)
  self.assertEqual(loopback_endpoint('127.0.0.1:9090'),'http://127.0.0.1:9090')
 def test_limits(self):
  def fetch(e,s,p):return {'mode':'global','connections':[{}]*150,'proxies':{}}
  r=snapshot('Stash','http://127.0.0.1:9090','',fetch)
  self.assertEqual(len(r['connections']),128);self.assertTrue(r['connections_truncated'])
 def test_scalar(self):self.assertEqual(scalar('"abc"'),'abc');self.assertEqual(scalar("'abc'"),'abc')

class FormatTests(unittest.TestCase):
 def test_missing_required_fields_is_partial(self):
  r=snapshot('Stash','http://127.0.0.1:9090','',lambda *args: {'mode':'rule'})
  self.assertEqual(r['status'],'partial')
  self.assertEqual({e['part'] for e in r['errors']},{'proxies','connections'})
