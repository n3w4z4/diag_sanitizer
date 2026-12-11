import io, unittest
from engine import Engine

class StreamingTests(unittest.TestCase):
    def engine(self,custom=None):
        return Engine(dict(key='ab'*32,domains=['internal.example.com'],terms=['server123'],rules=['secrets','ips','hosts'],custom=custom or [],profile=True))
    def stream(self,e,text,verify=True,mappings=True):
        out=io.StringIO(); info,rows=e.stream(io.StringIO(text,newline=''),out,mappings,verify); return out.getvalue(),info,rows
    def test_pem(self):
        original='prefix -----BEGIN RSA PRIVATE KEY-----\r\nSECRET-RAW\r\n-----END EC PRIVATE KEY-----\r\nSTILL-SECRET\r\n-----END RSA PRIVATE KEY----- suffix\r\nnormal\r\n'
        out,info,rows=self.stream(self.engine(),original)
        self.assertEqual(out,'prefix [REDACTED_PRIVATE_KEY]\r\n suffix\r\nnormal\r\n')
        self.assertEqual(info['counts']['private_keys'],1)
        self.assertNotIn('SECRET-RAW',str(info)+str(rows))
        self.assertEqual(info['warnings'],{})
    def test_same_line_multiple(self):
        out,info,_=self.stream(self.engine(),'before -----BEGIN PRIVATE KEY-----a-----END PRIVATE KEY----- middle -----BEGIN OPENSSH PRIVATE KEY-----b-----END OPENSSH PRIVATE KEY----- after\n')
        self.assertEqual(out,'before [REDACTED_PRIVATE_KEY] middle [REDACTED_PRIVATE_KEY] after\n')
        self.assertEqual(info['counts']['private_keys'],2)
    def test_unterminated(self):
        out,info,_=self.stream(self.engine(),'normal\n-----BEGIN PRIVATE KEY-----\nPRIVATE\nother\n')
        self.assertEqual(out,'normal\n[REDACTED_PRIVATE_KEY]\n')
        self.assertEqual(info['warnings'],{'unterminated_private_key':1})
    def test_inline_counts_no_verification(self):
        e=self.engine()
        def fail(*args): raise AssertionError('unexpected verification')
        e.detect=fail
        out,info,rows=self.stream(e,'ip=10.0.0.1\nip=10.0.0.1\n',False,True)
        self.assertEqual(info['counts']['ips'],2)
        self.assertEqual(info['replacements'][0]['count'],2)
        self.assertEqual(rows[0]['before'],2)
    def test_detection_does_not_generate_pseudonyms(self):
        e=self.engine()
        def fail(*args): raise AssertionError('unexpected pseudonym')
        e.pseudo=fail
        self.assertEqual(e.detect('10.0.0.1',e.line_rules,__import__('collections').Counter())[('ips','10.0.0.1')],1)
    def test_file_scope_and_line_scope(self):
        rule={'id':'multi','token':'MULTI','patterns':['alpha\\nbeta'],'scope':'file'}
        out,info,_=self.stream(self.engine([rule]),'alpha\nbeta\n')
        self.assertNotIn('alpha',out);self.assertEqual(info['counts']['multi'],1)
        rule['scope']='line'
        out,_,_=self.stream(self.engine([rule]),'alpha\nbeta\n')
        self.assertEqual(out,'alpha\nbeta\n')
