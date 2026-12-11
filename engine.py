"""Standard-library deterministic text sanitizer. No external runtime."""
import collections
import functools
import hashlib
import hmac
import ipaddress
import re

TOKEN = re.compile(r'<[A-Z]+:[0-9a-f]{24}>|\[REDACTED_PRIVATE_KEY\]')
BUILTINS = {
    'secrets': [('SECRET', r'(?im)\b(?:authorization|proxy-authorization)\s*[:=]\s*[^\r\n]+'), ('SECRET', r'(?im)(?:\b(?:password|passwd|passphrase|secret|api[_-]?key|token|client_secret|authorization|hec_token)\b[\"\']?\s*[:=]\s*)(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|[^\s,;\r\n]+)')],
    'sessionCookies': [('COOKIE', r'(?im)\b(?:set-cookie|cookie|sessionid|session_id)\s*[:=]\s*[^\r\n]+')],
    'ips': [('IP', r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])'), ('IP', r'(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])')],
    'hosts': [('HOST', r'(?im)\b(?:host(?:name)?|fqdn|server)\s*[:=]\s*[a-z0-9_-]+(?:\.[a-z0-9_-]+)*'), ('EMAIL', r'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b'), ('MAC', r'(?i)(?<![\w:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![\w:])')],
    'users': [('USER', r'(?im)\b(?:user(?:name)?|account)\s*[:=]\s*[^\s,;\r\n]+')],
    'paths': [('USER', r'(?i)(?<=/home/)[^/\s]+'), ('USER', r'(?i)(?<=\\Users\\)[^\\\s]+')],
}

PEM_BEGIN = re.compile(r'-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----')

class Engine:
    def __init__(self, spec):
        self.key = bytes.fromhex(spec['key'])
        self.profile = spec.get('profile', False)
        self.line_rules = []; self.file_rules = []
        native = []
        for name in spec['rules']:
            for token, pattern in BUILTINS[name]: native.append((name,token,re.compile(pattern),None))
        self.line_rules.extend(r for r in native if r[0] in ('secrets','sessionCookies') or r[1]=='EMAIL')
        for values,name,token,boundary in [(spec['domains'],'internalDomains','DOMAIN',r'(?![\w-]|\.[\w-])'),(spec['terms'],'sensitive_terms','TERM',r'(?![\w-])')]:
            if values:
                pattern=re.compile(r'(?<![\w-])(?:'+'|'.join(re.escape(x) for x in sorted(values,key=lambda x:(-len(x),x)))+')'+boundary,re.I)
                self.line_rules.append((name,token,pattern,'.' if token=='DOMAIN' else None))
        self.line_rules.extend(r for r in native if r[0] not in ('secrets','sessionCookies') and r[1]!='EMAIL')
        for rule in spec['custom']:
            dest=self.file_rules if rule.get('scope','line')=='file' else self.line_rules
            for pattern in rule['patterns']: dest.append((rule['id'],rule['token'],re.compile(pattern),rule.get('prefilter')))
        self.pem_enabled = 'secrets' in spec['rules']

    @functools.lru_cache(maxsize=16384)
    def pseudo(self, token, value):
        return '<%s:%s>' % (token,hmac.new(self.key,(token+'\0'+value).encode(),hashlib.sha256).hexdigest()[:24])

    @staticmethod
    def segments(text):
        pos=0
        for m in TOKEN.finditer(text):
            if m.start()>pos: yield False,text[pos:m.start()]
            yield True,m.group(); pos=m.end()
        if pos<len(text): yield False,text[pos:]

    @staticmethod
    def canonical(token,value):
        if not value: return None
        if token=='IP':
            try: return str(ipaddress.ip_address(value))
            except ValueError: return None
        return value.lower() if token in ('HOST','DOMAIN','TERM','EMAIL','MAC') else value

    @staticmethod
    def eligible(name,token,text,pre):
        if pre is not None and pre not in text: return False
        if token=='EMAIL' and name=='hosts': return '@' in text
        if token=='MAC' and name=='hosts': return ':' in text
        if token=='IP' and name=='ips': return '.' in text or ':' in text
        if name in ('secrets','sessionCookies','users') or (name=='hosts' and token=='HOST'): return ':' in text or '=' in text
        if name=='paths': return '/' in text or '\\' in text
        return True

    def apply(self,text,rules,counts,replacements,mappings,profile):
        import time
        parts=list(self.segments(text))
        for name,token,pattern,pre in rules:
            if not self.eligible(name,token,text,pre): continue
            tick=time.perf_counter() if self.profile else 0
            updated=[]
            for protected,part in parts:
                if protected: updated.append((True,part)); continue
                pos=0
                for m in pattern.finditer(part):
                    value=m.group(); canonical=self.canonical(token,value)
                    if canonical is None: continue
                    if m.start()>pos: updated.append((False,part[pos:m.start()]))
                    replacement=self.pseudo(token,canonical)
                    updated.append((True,replacement)); pos=m.end()
                    counts[name]+=1
                    if mappings: replacements[(name,value,replacement)]+=1
                if pos<len(part): updated.append((False,part[pos:]))
            parts=updated
            if self.profile: profile['sanitize:'+name]+=time.perf_counter()-tick
        return ''.join(part for _,part in parts)

    def detect(self,text,rules,profile):
        import time
        found=collections.Counter(); parts=[s for protected,s in self.segments(text) if not protected]
        for name,token,pattern,pre in rules:
            if not self.eligible(name,token,text,pre): continue
            tick=time.perf_counter() if self.profile else 0
            for part in parts:
                for m in pattern.finditer(part):
                    if self.canonical(token,m.group()) is not None: found[(name,m.group())]+=1
            if self.profile: profile['verify:'+name]+=time.perf_counter()-tick
        return found

    def stream(self,source,destination,mappings=False,verify=False):
        counts=collections.Counter(); replacements=collections.Counter(); residual=collections.Counter(); profile=collections.Counter()
        state=None; warnings=collections.Counter()
        def pem(line):
            nonlocal state
            if not self.pem_enabled: return line
            chunks=[]
            while line:
                if state:
                    end='-----END '+state+'-----'; pos=line.find(end)
                    if pos<0: return ''.join(chunks)
                    line=line[pos+len(end):]; state=None
                    continue
                m=PEM_BEGIN.search(line) if '-----BEGIN ' in line else None
                if not m: chunks.append(line); break
                chunks.append(line[:m.start()]); chunks.append('[REDACTED_PRIVATE_KEY]')
                counts['private_keys']+=1; state=m.group(1); line=line[m.end():]
                # Preserve a line separator when the block continues across records.
                if '-----END '+state+'-----' not in line:
                    chunks.append('\r\n' if line.endswith('\r\n') else '\n' if line.endswith('\n') else '')
                    break
            return ''.join(chunks)
        # Explicit file-scoped rules require buffering; ordinary files stream.
        if self.file_rules:
            import io
            target=io.StringIO()
        else: target=destination
        for line in source:
            line=pem(line)
            if not line: continue
            # Protect line terminators from regexes such as whitespace and dotall.
            body=line.rstrip('\r\n'); ending=line[len(body):]
            result=self.apply(body,self.line_rules,counts,replacements,mappings or verify,profile)
            if verify and not self.file_rules: residual.update(self.detect(result,self.line_rules,profile))
            target.write(result+ending)
        if state: warnings['unterminated_private_key']+=1
        if self.file_rules:
            result=self.apply(target.getvalue(),self.file_rules,counts,replacements,mappings or verify,profile)
            if verify:
                import io
                for line in io.StringIO(result): residual.update(self.detect(line.rstrip('\r\n'),self.line_rules,profile))
                residual.update(self.detect(result,self.file_rules,profile))
            destination.write(result)
        before=collections.Counter()
        for (name,value,replacement),n in replacements.items(): before[(name,value)]+=n
        rows=[{'rule':k[0],'original':k[1],'before':before[k],'after':residual[k]} for k in sorted(before.keys()|residual.keys())] if (mappings or verify) else []
        info={'counts':dict(counts),'replacements':[{'ruleId':k[0],'original':k[1],'replacement':k[2],'count':v} for k,v in replacements.items()] if mappings else [],'warnings':dict(warnings),'profile_seconds':dict(profile)}
        return info,rows

    def sanitize(self,text,mappings=False):
        import io
        out=io.StringIO(); info,_=self.stream(io.StringIO(text,newline=''),out,mappings)
        return out.getvalue(),info

    def audit_path(self,original,after):
        # Path rendering changes token syntax; do not re-sanitize original path.
        profile=collections.Counter(); found=self.detect(after,self.line_rules+self.file_rules,profile)
        return [{'rule':k[0],'original':k[1],'before':0,'after':v} for k,v in sorted(found.items())]

_ENGINE=None

def init_worker(spec):
    global _ENGINE
    _ENGINE=Engine(spec)

def work(source, destination, original, newname, started, verify, mappings):
    import time
    info, rows=_ENGINE.stream(source,destination,mappings,verify)
    if verify: rows.extend(_ENGINE.audit_path(original,newname))
    return info,rows,round(time.monotonic()-started,3)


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
