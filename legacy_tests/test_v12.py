import io, json, sys, tarfile, tempfile, threading, time, unittest, subprocess
from pathlib import Path
from unittest.mock import patch
import sanitize_diag as s

class Parallel(unittest.TestCase):
    def test_parallel_isolation_order_and_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); key=p/'key'; key.write_text('a'*64)
            cli=p/'cli'; cli.write_text('#!/bin/sh\nexit 0\n'); cli.chmod(0o700)
            src=p/'in.tar.gz'; out=p/'out.tar.gz'
            with tarfile.open(src,'w:gz') as t:
                for i in range(8):
                    data=f'CONTENT-{i}'.encode(); m=tarfile.TarInfo(f'diag/{i}.log'); m.size=len(data); t.addfile(m,io.BytesIO(data))
            lock=threading.Lock(); active=peak=0
            def fake(cmd, **kw):
                nonlocal active,peak
                raw=Path(cmd[cmd.index('-o')-1]); clean=Path(cmd[cmd.index('-o')+1]); rep=Path(cmd[cmd.index('--report')+1]); data=raw.read_bytes()
                if data.startswith(b'CONTENT-'):
                    with lock: active+=1; peak=max(peak,active)
                    try:
                        time.sleep(.1)
                        self.assertEqual(raw.read_bytes(),data)
                        if data==b'CONTENT-2': raise subprocess.TimeoutExpired(cmd,kw['timeout'])
                        clean.write_bytes(data.replace(b'CONTENT',b'SAFE'))
                    finally:
                        with lock: active-=1
                else: clean.write_bytes(data)
                rep.write_text(json.dumps({'counts':{'mock':1}})); return subprocess.CompletedProcess(cmd,0)
            with patch.object(sys,'argv',['x',str(src),str(out),'--key-file',str(key),'--cli',str(cli),'--workers','4','--quiet']), patch.object(s.subprocess,'run',side_effect=fake): s.main()
            self.assertGreaterEqual(peak,2); self.assertLessEqual(peak,4)
            with tarfile.open(out) as t:
                self.assertEqual(t.getnames(),[f'diag/{i}.log' for i in range(8) if i!=2])
                for i in range(8):
                    if i!=2: self.assertEqual(t.extractfile(f'diag/{i}.log').read(),f'SAFE-{i}'.encode())
            report=json.loads(Path(str(out)+'.json').read_text()); self.assertEqual(report['workers'],4); self.assertEqual(report['files']['excluded_timeout'],1); self.assertEqual(report['matches_by_rule']['mock'],7)
