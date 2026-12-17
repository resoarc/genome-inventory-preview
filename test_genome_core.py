import json, tempfile, unittest, zipfile, subprocess, sys, time, urllib.request, socket
from pathlib import Path
import genome_core as g
class GenomeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.root=Path(self.temp.name)
        self.src=self.root/'sample'; self.src.mkdir()
        self.f=self.src/'calc.py'
        self.f.write_text('import math\n\ndef add(a,b):\n    return a+b\n\ndef distance(a):\n    return math.sqrt(a)\n',encoding='utf-8')
    def tearDown(self): self.temp.cleanup()
    def registry(self): return g.scan(self.src,'fixture')
    def approval(self,a): return {'asset_id':a['id'],'source_sha256':a['file_sha256'],'component_sha256':a['sha256'],'reuse_authorized':True,'license':'MIT','rights_evidence':'synthetic test fixture authored for this test','approved_by':'fixture test'}
    def test_structure_and_dependencies(self):
        r=self.registry(); self.assertEqual(len(r['assets']),2)
        self.assertEqual(r['assets'][0]['dependencies_hint'],[])
        self.assertEqual(r['assets'][1]['dependencies_hint'],['math'])
        self.assertTrue(all(a['quality_status']=='unverified' and not a['source_retained'] for a in r['assets']))
    def test_selected_input_only(self):
        (self.src/'bad.py').write_text('def broken(: pass')
        r=g.scan(self.src,'fixture',['calc.py'])
        self.assertEqual(r['files_read'],1); self.assertEqual(len(r['assets']),2); self.assertEqual(r['issues'],[])
    def test_search(self): self.assertEqual([a['name'] for a in g.search(self.registry(),'distance')],['distance'])
    def test_hash_bound_export_and_fixture_reuse(self):
        a=self.registry()['assets'][0]
        p=Path(g.export(self.src,a,self.approval(a),self.root/'bank'))
        m=json.loads((p/'manifest.json').read_text(encoding='utf-8'))
        self.assertFalse(m['reuse_ready'])
        ns={}; exec(compile((p/'component.py').read_text(),'<authored-fixture>','exec'),ns)
        self.assertEqual(ns['add'](3,4),7)
    def test_unapproved_export_denied(self):
        with self.assertRaises(ValueError): g.export(self.src,self.registry()['assets'][0],{},self.root/'bank')
    def test_changed_source_denied(self):
        a=self.registry()['assets'][0]; self.f.write_text('def add(a,b): return 0\n')
        with self.assertRaises(ValueError): g.export(self.src,a,self.approval(a),self.root/'bank')
    def test_secret_filtered(self):
        (self.src/'config.py').write_text('api_key = "synthetic-long-placeholder"\ndef leak(): return api_key\n')
        r=self.registry(); self.assertEqual(len(r['assets']),2); self.assertEqual(len(r['issues']),1)
        self.assertNotIn('synthetic-long-placeholder',json.dumps(r))
    def test_zip_no_traversal(self):
        z=self.root/'app.zip'
        with zipfile.ZipFile(z,'w') as a:
            a.writestr('../escape.py','def nope(): pass\n')
            a.writestr('app/main.py','def ok(): return 1\n')
        r=g.scan(z,'fixture'); self.assertEqual([a['name'] for a in r['assets']],['ok'])
        self.assertFalse((self.root/'escape.py').exists())
    def test_untrusted_source_not_executed(self):
        (self.src/'untrusted.py').write_text('raise RuntimeError("must not run")\ndef safe(): return 1\n')
        self.assertEqual(len(self.registry()['assets']),3)
    def test_nonpython_file_candidate(self):
        (self.src/'index.html').write_text('<p>test</p>')
        a=next(a for a in self.registry()['assets'] if a['kind']=='file')
        self.assertEqual(a['category'],'ui'); self.assertEqual(a['dependencies_hint'],['<unresolved>'])
    def test_api(self):
        p=self.root/'registry.json'; g.jsonwrite(p,self.registry())
        with socket.socket() as s: s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
        proc=subprocess.Popen([sys.executable,str(g.ROOT/'genome_core.py'),'serve',str(p),'--port',str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            url=f'http://127.0.0.1:{port}/assets?q=distance'
            for _ in range(30):
                try:
                    with urllib.request.urlopen(url,timeout=1) as r: result=json.load(r)
                    break
                except OSError: time.sleep(.1)
            else: self.fail('API did not start')
            self.assertEqual([a['name'] for a in result['assets']],['distance'])
        finally: proc.terminate(); proc.wait(timeout=5)
if __name__=='__main__': unittest.main()
