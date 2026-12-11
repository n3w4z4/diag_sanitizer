import io, json, pathlib, subprocess, sys, tarfile, tempfile, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]

class SchedulerTests(unittest.TestCase):
    def test_timeout_and_completion_order(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td); src=p/'in.tar.gz'; out=p/'out.tar.gz'; key=p/'key'; cfg=p/'config.json'
            key.write_text('ab'*32)
            cfg.write_text(json.dumps({'custom_rules':[{'id':'slow','label':'slow','description':'test','mode':'pseudo','token':'SLOW','patterns':['^(a+)+$']}]}))
            files=[('slow.log',b'a'*100+b'!'),('fast.log',b'ip=10.0.0.1'),('next.log',b'hello'),('skip.bin',b'ignored')]
            with tarfile.open(src,'w:gz') as t:
                for name,data in files:
                    m=tarfile.TarInfo(name);m.size=len(data);t.addfile(m,io.BytesIO(data))
            r=subprocess.run([sys.executable,str(ROOT/'sanitize_diag.py'),str(src),str(out),'--key-file',str(key),'--config',str(cfg),'--workers','2','--timeout','3','--progress-interval','0.2','--show-active-paths'],capture_output=True,timeout=30)
            self.assertEqual(r.returncode,0,r.stderr.decode())
            with tarfile.open(out) as t:
                self.assertEqual(t.getnames(),['fast.log','next.log'])
                self.assertNotIn(b'10.0.0.1',t.extractfile('fast.log').read())
            rep=json.loads(pathlib.Path(str(out)+'.json').read_text())
            self.assertEqual(rep['status'],'completed_with_timeouts')
            self.assertEqual(rep['files']['target_bytes'],sum(len(x[1]) for x in files[:3]))
            self.assertEqual(rep['files']['resolved_bytes'],rep['files']['target_bytes'])
            self.assertEqual(rep['files']['sanitized_input_bytes'],sum(len(x[1]) for x in files[1:3]))
            self.assertEqual([x['status'] for x in rep['processed_files']],['timed_out','completed','completed','skipped'])
            self.assertEqual(rep['processed_files'][1]['replacements'],1)
            self.assertIn(b'Worker 1:',r.stderr); self.assertIn(b'slow.log',r.stderr)
            self.assertIn(b'MiB/s',r.stderr)
            private=pathlib.Path(str(out)+'.timeouts.private.json')
            self.assertEqual(json.loads(private.read_text())['files'][0]['original_path'],'slow.log')
            self.assertEqual(private.stat().st_mode&0o777,0o600)

    def test_replacement_worker(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td); src=p/'in.tar.gz'; out=p/'out.tar.gz'; key=p/'key'; cfg=p/'config.json'
            key.write_text('ab'*32);cfg.write_text(json.dumps({'custom_rules':[{'id':'slow','label':'slow','description':'test','mode':'pseudo','token':'SLOW','patterns':['^(a+)+$']}]}))
            with tarfile.open(src,'w:gz') as t:
                for name,data in [('slow.log',b'a'*100+b'!'),('after.log',b'ok')]:
                    m=tarfile.TarInfo(name);m.size=len(data);t.addfile(m,io.BytesIO(data))
            r=subprocess.run([sys.executable,str(ROOT/'sanitize_diag.py'),str(src),str(out),'--key-file',str(key),'--config',str(cfg),'--workers','1','--timeout','3','--quiet'],capture_output=True,timeout=30)
            self.assertEqual(r.returncode,0,r.stderr.decode())
            self.assertNotIn(b'slow.log',r.stderr)
            with tarfile.open(out) as t:self.assertEqual(t.getnames(),['after.log'])
