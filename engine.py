"""Standard-library deterministic text sanitizer. No external runtime."""
import collections
import functools
import hashlib
import hmac
import ipaddress
import re

TOKEN = re.compile(r'<[A-Z]+:[0-9a-f]{24}>')
BUILTINS = {
    'secrets': [('SECRET', r'(?im)\b(?:authorization|proxy-authorization)\s*[:=]\s*[^\r\n]+'), ('SECRET', r'(?im)(?:\b(?:password|passwd|passphrase|secret|api[_-]?key|token|client_secret|authorization|hec_token)\b[\"\']?\s*[:=]\s*)(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|[^\s,;\r\n]+)')],
    'sessionCookies': [('COOKIE', r'(?im)\b(?:set-cookie|cookie|sessionid|session_id)\s*[:=]\s*[^\r\n]+')],
    'ips': [('IP', r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])'), ('IP', r'(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])')],
    'hosts': [('HOST', r'(?im)\b(?:host(?:name)?|fqdn|server)\s*[:=]\s*[a-z0-9_-]+(?:\.[a-z0-9_-]+)*'), ('EMAIL', r'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b'), ('MAC', r'(?i)(?<![\w:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![\w:])')],
    'users': [('USER', r'(?im)\b(?:user(?:name)?|account)\s*[:=]\s*[^\s,;\r\n]+')],
    'paths': [('USER', r'(?i)(?<=/home/)[^/\s]+'), ('USER', r'(?i)(?<=\\Users\\)[^\\\s]+')],
}

class Engine:
    def __init__(self, spec):
        self.key = bytes.fromhex(spec['key'])
        self.rules = []
        self.domains = None
        self.literal = None
        if spec['domains']:
            self.domains = re.compile(r'(?<![\w-])(?:'+'|'.join(re.escape(x) for x in sorted(spec['domains'],key=lambda x:-len(x)))+r')(?![\w-]|\.[\w-])',re.I)
        if spec['terms']:
            self.literal = re.compile(r'(?<![\w-])(?:'+'|'.join(re.escape(x) for x in sorted(spec['terms'],key=lambda x:(-len(x),x)))+r')(?![\w-])',re.I)
        for name in spec['rules']:
            for token, pattern in BUILTINS[name]: self.rules.append((name,token,re.compile(pattern)))
        for rule in spec['custom']:
            for pattern in rule['patterns']: self.rules.append((rule['id'],rule['token'],re.compile(pattern)))

    @functools.lru_cache(maxsize=16384)
    def pseudo(self, token, value):
        return '<%s:%s>' % (token,hmac.new(self.key,(token+'\0'+value).encode(),hashlib.sha256).hexdigest()[:24])

    def sanitize(self, text, mappings=False):
        counts=collections.Counter(); replacements=collections.Counter()
        def apply(pattern, name, token, text):
            if pattern is None: return text
            def sub(m):
                value=m.group(); canonical=value.lower() if token in ('HOST','DOMAIN','TERM','EMAIL','MAC') else value
                if not value: return value
                if token=='IP':
                    try: canonical=str(ipaddress.ip_address(value))
                    except ValueError: return value
                replacement=self.pseudo(token,canonical)
                counts[name]+=1
                if mappings: replacements[(name,value,replacement)]+=1
                return replacement
            # Never reinterpret generated pseudonyms as input to later rules.
            parts=[]; end=0
            for match in TOKEN.finditer(text):
                parts.append(pattern.sub(sub,text[end:match.start()])); parts.append(match.group()); end=match.end()
            parts.append(pattern.sub(sub,text[end:])); return ''.join(parts)
        # Credentials first: a partial domain replacement must not split a secret.
        for name, token, pattern in self.rules:
            if name in ('secrets','sessionCookies'): text=apply(pattern,name,token,text)
        for name, token, pattern in self.rules:
            if token == 'EMAIL': text=apply(pattern,name,token,text)
        # Domains before hostname literals, independently of hostname recognition.
        text=apply(self.domains,'internalDomains','DOMAIN',text)
        text=apply(self.literal,'sensitive_terms','TERM',text)
        for name, token, pattern in self.rules:
            if name not in ('secrets','sessionCookies') and token != 'EMAIL': text=apply(pattern,name,token,text)
        return text, {'counts':dict(counts),'replacements':[{'ruleId':k[0],'original':k[1],'replacement':k[2],'count':v} for k,v in replacements.items()]}

    def audit(self, before, after):
        def scan(text):
            # Same rule semantics on independent original/final text; known domains and terms.
            _, info=self.sanitize(text,True)
            return collections.Counter({(e['ruleId'],e['original']):e['count'] for e in info['replacements']})
        a,b=scan(before),scan(after)
        return [{'rule':k[0],'original':k[1],'before':a[k],'after':b[k]} for k in sorted(a.keys()|b.keys())]

_ENGINE=None

def init_worker(spec):
    global _ENGINE
    _ENGINE=Engine(spec)

def work(data, original, newname, started, auditing, mappings):
    import time
    result, info=_ENGINE.sanitize(data.decode('utf-8'),mappings)
    rows=[]
    if auditing:
        rows=_ENGINE.audit(data.decode('utf-8'),result)+_ENGINE.audit(original,newname)
    return result.encode('utf-8'),info,rows,round(time.monotonic()-started,3)


@functools.lru_cache(maxsize=16384)
def _sanitized_component(part):
    return _ENGINE.sanitize(part)[0].rstrip("\r\n")

def sanitized_path(name):
    """Sanitize path inside the worker, covered by the same deadline as content."""
    from pathlib import PurePosixPath
    parts = []
    for part in PurePosixPath(name).parts:
        value = _sanitized_component(part)
        value = re.sub(r'<([A-Z]+):([0-9a-fA-F]+)>',r'\1-\2',value)
        if not value or value in ('.','..') or any(c in value for c in '/\\:<>') or any(ord(c)<32 for c in value):
            raise ValueError('Unsafe sanitized path')
        parts.append(value)
    return '/'.join(parts)
