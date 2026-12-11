import json, tempfile, unittest, subprocess, re, sys, tarfile, io
from pathlib import Path
from unittest.mock import patch
import sanitize_diag as s

class V11(unittest.TestCase):
    def test_discovery_nested(self):
        details={}
        terms,domains=s.inventory_terms({'_meta':{'hostvars':{'idx':{'dns_domain':{'a':['internal.example.com','10.1.1.1']},'ansible_host':'idx.internal.example.com'}}}}, {'inventory_discover_domains':True},details)
        self.assertEqual(domains,{'internal.example.com'})
        self.assertIn('idx:dns_domain.a[0]',details['domain_candidates'][0]['sources'])
        self.assertEqual(re.search(s.domain_patterns(domains)[0],'idx.internal.example.com.').group(),'idx.internal.example.com.')
        self.assertIsNone(re.search(s.domain_patterns(domains)[0],'idx.internal.example.com.other'))
    def test_rules(self):
        rule={'id':'employee','label':'Employee','description':'ID','mode':'pseudo','token':'EMPLOYEE','patterns':[r'\bEMP\d{6}\b']}
        self.assertEqual(s.validate_custom_rules([rule]),[rule])
        with self.assertRaises(ValueError): s.validate_custom_rules([rule,rule])
    def test_audit_and_gate(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); key=p/'key';key.write_text('a'*64)
            cfg=p/'config.json';cfg.write_text(json.dumps({'domains':['internal.example.com'],'custom_rules':[{'id':'employee','label':'Employee','description':'ID','mode':'pseudo','token':'EMPLOYEE','patterns':[r'\bEMP\d{6}\b']}]}))
            cli=p/'cli';cli.write_text('#!'+sys.executable+'\nimport sys,json,pathlib\na=sys.argv; assert len(json.loads(pathlib.Path(a[a.index("--rules-file")+1]).read_text()))==2; raw=pathlib.Path(a[a.index("-o")-1]).read_bytes(); pathlib.Path(a[a.index("-o")+1]).write_bytes(raw.replace(b"EMP123456",b"<EMPLOYEE:1234>")); pathlib.Path(a[a.index("--report")+1]).write_text(json.dumps({"counts":{"employee":1},"replacements":[{"ruleId":"employee","original":"EMP123456","replacement":"<EMPLOYEE:1234>","count":1}]}))\n');cli.chmod(0o700)
            src=p/'in.tar.gz';out=p/'out.tar.gz'; data=b'EMP123456 internal.example.com.'
            with tarfile.open(src,'w:gz') as t:
                m=tarfile.TarInfo('diag/splunkd.log');m.size=len(data);t.addfile(m,io.BytesIO(data))
            args=['x',str(src),str(out),'--key-file',str(key),'--cli',str(cli),'--config',str(cfg),'--quiet','--redaction-report','--fail-on-residual','--discovery-report',str(p/'discovery.private.json')]
            with patch.object(sys,'argv',args),self.assertRaises(SystemExit):s.main()
            self.assertFalse(out.exists())
            report=json.loads(Path(str(out)+'.redactions.private.json').read_text());self.assertEqual(report['redactions'][0]['original'],'EMP123456');self.assertEqual(report['redactions'][0]['occurrences'],1)
            verify=Path(str(out)+'.verification.private.json');self.assertEqual(verify.stat().st_mode & 0o777,0o600);self.assertEqual(json.loads(verify.read_text())['residuals'][0]['original'],'internal.example.com.')
            self.assertEqual(json.loads((p/'discovery.private.json').read_text())['effective_domains'],['internal.example.com'])
            with patch.object(sys,'argv',['x','--dry-run','--key-file',str(key),'--cli',str(cli),'--config',str(cfg),'--quiet']):s.main()
