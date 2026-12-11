import contextlib, io, json, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import sanitize_diag as s

class V13(unittest.TestCase):
    def test_config_errors(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'config.json'
            for raw, expected in [(r'{"patterns":["\d+"]}', 'line 1, column'), ('{"inventory_discover_domains":"true"}', 'inventory_discover_domains'), ('[]','expected a JSON object'), ('{"sensitive_terms":[{}]}','sensitive_terms[0]')]:
                p.write_text(raw)
                with self.assertRaisesRegex(s.SafeError, __import__('re').escape(expected)): s.load_config(p)
    def test_regex_debug(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'key').write_text('a'*64); (p/'cli').touch(); (p/'cli').chmod(0o700)
            rule={'id':'example','label':'example','description':'example','mode':'pseudo','token':'EXAMPLE','patterns':['[private-pattern']}
            (p/'config').write_text(json.dumps({'domains':['example.org'],'custom_rules':[rule]}))
            args=['x','--dry-run','--quiet','--key-file',str(p/'key'),'--cli',str(p/'cli'),'--config',str(p/'config'),'--debug-log',str(p/'debug')]
            out=io.StringIO()
            with patch.object(sys,'argv',args),contextlib.redirect_stderr(out),self.assertRaises(SystemExit): s.main()
            self.assertIn('custom_rules[0].patterns[0]: invalid JavaScript regex syntax',out.getvalue()); self.assertNotIn('private-pattern',out.getvalue())
            self.assertEqual((p/'debug').stat().st_mode & 0o777,0o600); self.assertIn('Subprocess stderr:',(p/'debug').read_text())
            original=(p/'debug').read_bytes()
            with patch.object(sys,'argv',args),contextlib.redirect_stderr(out),self.assertRaises(SystemExit): s.main()
            self.assertEqual((p/'debug').read_bytes(),original)
