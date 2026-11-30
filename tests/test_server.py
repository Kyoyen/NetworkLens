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

    def test_manual_prefs_and_session_lifecycle_endpoints(self):
        from tests.test_manager import sample
        for route in ('manual-proxy', 'prefs', 'sample-now', 'delete-session'):
            with self.subTest(route=route):
                self.assertEqual(self.req('/api/' + route, token=False, data={})[0], 401)
        self.assertEqual(self.req('/api/manual-proxy', data={'node': 'vmess://private'})[0], 400)
        self.assertEqual(self.req('/api/manual-proxy', data={'software': 'Stash', 'mode': 'rule'})[0], 200)
        self.assertEqual(self.req('/api/prefs', data={'interval': 45, 'include_logs': True})[0], 200)
        state = json.loads(self.req('/api/state')[1])
        self.assertEqual(state['manual_proxy']['software'], 'Stash')
        self.assertEqual(state['prefs']['interval'], 45)
        self.assertTrue(state['prefs']['include_logs'])
        sid = state['session_id']
        self.assertEqual(json.loads(self.req(f'/api/session?id={sid}')[1])['manual_proxy']['mode'], 'rule')
        self.assertEqual(self.req('/api/sample-now', data={})[0], 400)
        self.assertEqual(self.req('/api/delete-session', data={'session_id': '../outside'})[0], 400)
        started = threading.Event()
        def observed_sample(**kwargs):
            started.set()
            return sample(**kwargs)
        self.manager.collector = observed_sample
        self.assertEqual(self.req('/api/start', data={})[0], 200)
        self.assertTrue(started.wait(2))
        self.manager.worker.join(2)
        active = self.manager.session_id
        self.assertEqual(self.req('/api/delete-session', data={'session_id': active})[0], 400)
        self.assertEqual(self.req('/api/sample-now', data={})[0], 200)
        self.manager.worker.join(2)
        self.assertEqual(len(json.loads(self.req('/api/state')[1])['samples']), 2)
        self.assertEqual(self.req('/api/delete-session', data={'session_id': sid})[0], 200)
        self.assertEqual(self.req(f'/api/session?id={sid}')[0], 400)

    def test_collect_route_can_recheck_without_saving_preferences(self):
        from tests.test_manager import sample

        saved_targets = ['https://first.test/', 'https://second.test/']
        self.assertEqual(self.req('/api/prefs', data={'targets': saved_targets})[0], 200)
        prefs_file = self.manager.directory / 'prefs.json'
        before = prefs_file.read_bytes()
        calls = []
        self.manager.collector = lambda **opts: calls.append(opts) or sample()
        options = dict(targets=['https://example.com/documentation-for-network-administrators/'],
                       extra_proxy='http://127.0.0.1:7890', include_logs=True)
        self.assertEqual(self.req('/api/collect', data={**options, 'save_prefs': 'false'})[0], 400)
        self.assertEqual(calls, [])
        self.assertEqual(self.req('/api/collect', data={**options, 'save_prefs': False})[0], 200)
        self.manager.worker.join(2)
        self.assertEqual(calls, [options])
        self.assertEqual(prefs_file.read_bytes(), before)
        self.assertEqual(json.loads(self.req('/api/state')[1])['prefs']['targets'], saved_targets)

        self.assertEqual(self.req('/api/collect', data=options)[0], 200)
        self.manager.worker.join(2)
        self.assertEqual(json.loads(prefs_file.read_text())['targets'], options['targets'])

if __name__=='__main__': unittest.main()
