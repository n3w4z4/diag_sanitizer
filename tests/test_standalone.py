import io, json, os, pathlib, subprocess, sys, tarfile, tempfile, unittest
from engine import Engine
from sanitize_diag import inventory_terms
ROOT=pathlib.Path(__file__).resolve().parents[1]
class Tests(unittest.TestCase):
    def engine(self):
        return Engine(dict(key='ab'*32,domains=['internal.example.com'],terms=['server123','server123.internal.example.com'],rules=['secrets','sessionCookies','ips','hosts','users','paths'],custom=[]))
    def test_domain_and_host(self):
        e=self.engine(); result,info=e.sanitize('server123.internal.example.com',True)
        self.assertNotIn('server123',result); self.assertNotIn('internal.example.com',result)
        self.assertEqual(info['counts']['internalDomains'],1)
    def test_determinism(self):
        self.assertEqual(self.engine().sanitize('10.0.0.1')[0],self.engine().sanitize('10.0.0.1')[0])
    def test_secrets(self):
        result,_=self.engine().sanitize('password=abc.internal.example.com\nAuthorization: Bearer abc123\nuser=dan')
        for v in ['abc','Bearer','dan','internal.example.com']: self.assertNotIn(v,result)
    def test_inventory_domain_only(self):
        terms,domains=inventory_terms({'_meta':{'hostvars':{'server.internal.example.com':{}}}}, {'inventory_discover_hosts':False,'inventory_discover_domains':True})
        self.assertEqual(terms,set());self.assertEqual(domains,{'internal.example.com'})
    def test_archive(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td); src=p/'in.tar.gz'; out=p/'out.tar.gz'; key=p/'key'; cfg=p/'config.json'
            key.write_text('ab'*32);cfg.write_text(json.dumps({'domains':['internal.example.com'],'sensitive_terms':['server123']}))
            with tarfile.open(src,'w:gz') as t:
                for n in range(6):
                    data=b'server123.internal.example.com password=secret123 ip=10.0.0.1'; info=tarfile.TarInfo('file%d.log'%n);info.size=len(data);t.addfile(info,io.BytesIO(data))
            r=subprocess.run([sys.executable,str(ROOT/'sanitize_diag.py'),str(src),str(out),'--key-file',str(key),'--config',str(cfg),'--workers','2','--redaction-report','--fail-on-residual','--quiet'],capture_output=True,timeout=30)
            self.assertEqual(r.returncode,0,r.stderr.decode())
            with tarfile.open(out) as t:
                self.assertEqual(len(t.getmembers()),6)
                for m in t:
                    data=t.extractfile(m).read();self.assertNotIn(b'internal.example.com',data);self.assertNotIn(b'secret123',data)
            self.assertTrue(pathlib.Path(str(out)+'.redactions.private.json').is_file())
    def test_installer(self):
        with tempfile.TemporaryDirectory() as td:
            key=pathlib.Path(td)/'key';env=dict(os.environ,PYTHON_BIN=sys.executable)
            cmd=['bash',str(ROOT/'install.sh'),'--key-file',str(key),'--offline']
            subprocess.run(cmd,env=env,check=True,capture_output=True); old=key.read_bytes();self.assertEqual(len(old.strip()),64)
            subprocess.run(cmd,env=env,check=True,capture_output=True);self.assertEqual(old,key.read_bytes());self.assertEqual(key.stat().st_mode&0o777,0o600)
if __name__=='__main__': unittest.main()
