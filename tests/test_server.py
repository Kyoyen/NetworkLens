import json
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from netlens.manager import Manager
from netlens.server import make_server

class ServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.manager=Manager(self.tmp.name,lambda **kw:None)
        self.server=make_server(self.manager)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
        self.url,self.token=self.server.url.split('#')
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.manager.close(); self.tmp.cleanup()
    def req(self,path,token=True,data=None,headers=None):
        h={'X-Netlens-Token':self.token} if token else {}
        h.update(headers or {})
        if data is not None: h['Content-Type']='application/json'
        req=urllib.request.Request(self.url.rstrip('/')+path, data=json.dumps(data).encode() if data is not None else None,headers=h)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req,timeout=3) as r: return r.status,r.read()
        except urllib.error.HTTPError as e: return e.code,e.read()
    def test_token_origin_and_host(self):
        self.assertEqual(self.req('/api/state',False)[0],401)
        self.assertEqual(self.req('/api/state')[0],200)
        self.assertEqual(self.req('/api/note',data={'text':'x'},headers={'Origin':'https://evil.test'})[0],403)
        self.assertEqual(self.req('/api/state',headers={'Host':'evil.test'})[0],403)
    def test_no_arbitrary_file_or_command(self):
        self.assertEqual(self.req('/../../etc/passwd')[0],404)
        self.assertEqual(self.req('/api/session?id=../../etc/passwd')[0],400)
        self.assertEqual(self.req('/api/collect',data={'targets':['file:///etc/passwd']})[0],400)
    def test_note_export(self):
        self.assertEqual(self.req('/api/note',data={'text':'现象标记'})[0],200)
        code,body=self.req('/api/export?format=zip')
        self.assertEqual(code,200); self.assertTrue(body.startswith(b'PK'))

    def test_share_preview_and_confirmation_api(self):
        from tests.test_manager import sample
        self.assertEqual(self.req('/api/share-preview', data={})[0], 400)
        self.manager.collector = sample
        self.manager.collect(); self.manager.worker.join(2)
        self.assertEqual(self.req('/api/share-preview', token=False, data={})[0], 401)
        self.assertEqual(self.req('/api/share-preview', data={'options': {'include_raw': 'true'}})[0], 400)
        code, body = self.req('/api/share-preview', data={'options': {'include_raw': True}})
        self.assertEqual(code, 200)
        preview = json.loads(body)
        path = '/api/export?format=zip&review=' + preview['review_id']
        self.assertEqual(self.req(path)[0], 400)
        self.assertEqual(self.req(path+'&reviewed=1')[0], 200)

if __name__=='__main__': unittest.main()
