"""ResoArc Genome v0.1: local static inventory, candidate registry, controlled export."""
import argparse, ast, builtins, hashlib, io, json, os, re, stat, symtable, tokenize, zipfile
from pathlib import Path, PurePosixPath
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = Path(__file__).resolve().parent
MAX_FILE = 512*1024
MAX_TOTAL = 32*1024*1024
MAX_FILES = 2000
MAX_ENTRIES = 10000
SKIP = {'.git','.venv','venv','node_modules','__pycache__','dist','build','secrets','credentials','logs','backups','.wrangler'}
EXT = {'.py','.js','.ts','.jsx','.tsx','.css','.html','.java','.go','.rs','.c','.cpp','.h','.sql','.cs','.rb','.php'}
SECRET = re.compile(r'(?i)(-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:api[_-]?key|password|secret|access[_-]?token)\s*[:=]\s*["\x27][^"\x27\r\n]{8,}|(?:sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}))')
SAFE_NAME = re.compile(r'^[a-zA-Z0-9_.-]{1,100}$')
def now(): return datetime.now(timezone.utc).isoformat()
def sha(b): return hashlib.sha256(b).hexdigest()
def jsonwrite(path, data):
    path = Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    tmp = path.with_suffix(path.suffix+'.tmp')
    tmp.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')
    os.replace(tmp,path)
def relok(s):
    p=PurePosixPath(s)
    return not (p.is_absolute() or '\\' in s or ':' in s or any(x in ('.','..') or x.startswith('.') or x.lower() in SKIP for x in p.parts)) and p.suffix.lower() in EXT and not re.search(r'(?i)(secret|credential|password|token|private[_-]?key)',p.name)
def linklike(p):
    st=p.lstat()
    return p.is_symlink() or bool(getattr(st,'st_file_attributes',0)&0x400)
def inputs(target, only=()):
    target=Path(target)
    if linklike(target): raise ValueError('linked input rejected')
    target=target.resolve()
    allowed=set(only)
    if target.is_dir():
        if allowed:
            if len(allowed)>MAX_FILES: raise ValueError('too many selected files')
            for rel in sorted(allowed):
                if not relok(rel): raise ValueError('invalid selected path')
                p=target
                for item in PurePosixPath(rel).parts:
                    p=p/item
                    if not p.exists() or linklike(p): raise ValueError('missing or linked selected path')
                if not p.is_file() or p.stat().st_size>MAX_FILE: continue
                with p.open('rb') as f: b=f.read(MAX_FILE+1)
                if len(b)<=MAX_FILE: yield rel,b
            return
        visited=0
        for base,dirs,files in os.walk(target,followlinks=False):
            dirs[:]=sorted(d for d in dirs if not d.startswith('.') and d.lower() not in SKIP and not linklike(Path(base)/d))
            for name in sorted(files):
                visited+=1
                if visited>MAX_ENTRIES: raise ValueError('entry limit reached; narrow scope')
                p=Path(base)/name; rel=p.relative_to(target).as_posix()
                if (allowed and rel not in allowed) or not relok(rel) or linklike(p) or not p.is_file() or p.stat().st_size>MAX_FILE: continue
                with p.open('rb') as f: b=f.read(MAX_FILE+1)
                if len(b)<=MAX_FILE: yield rel,b
    elif target.suffix.lower()=='.zip':
        if target.stat().st_size>128*1024*1024: raise ValueError('archive size limit')
        with zipfile.ZipFile(target) as z:
            entries=z.infolist()
            if len(entries)>MAX_ENTRIES: raise ValueError('archive entry limit')
            seen=set()
            for i in entries:
                rel=i.filename
                if rel in seen: raise ValueError('duplicate zip path')
                seen.add(rel)
                if (allowed and rel not in allowed) or not relok(rel) or i.is_dir() or stat.S_ISLNK(i.external_attr>>16) or i.flag_bits&1 or i.file_size>MAX_FILE: continue
                if i.file_size>max(4096,i.compress_size*200): continue
                with z.open(i) as f: b=f.read(MAX_FILE+1)
                if len(b)<=MAX_FILE: yield rel,b
    elif relok(target.name) and target.stat().st_size<=MAX_FILE:
        with target.open('rb') as f: b=f.read(MAX_FILE+1)
        if len(b)<=MAX_FILE: yield target.name,b
    else: raise ValueError('unsupported input')
def decode(rel,b):
    if rel.endswith('.py'):
        enc,_=tokenize.detect_encoding(io.BytesIO(b).readline); return b.decode(enc)
    return b.decode('utf-8-sig')
def category(name,rel):
    s=(name+' '+rel).lower()
    for k,pat in [('test',r'test|fixture|assert'),('security',r'auth|encrypt|hash|saniti|permission|security|secret'),('recovery',r'retry|recover|rollback|repair'),('data',r'csv|json|parse|schema|convert|normaliz|serializ'),('integration',r'api|client|http|adapter|bridge'),('ui',r'\.css|\.html|\.tsx|\.jsx|render|layout|widget'),('algorithm',r'sort|search|score|rank|match|optim|calculat')]:
        if re.search(pat,s): return k
    return 'logic'
def globals_for(src):
    st=symtable.symtable(src,'<candidate>','exec')
    refs=set()
    def walk(t):
        for x in t.get_symbols():
            if x.is_global() and x.is_referenced(): refs.add(x.get_name())
        for c in t.get_children(): walk(c)
    walk(st)
    return sorted(refs-set(dir(builtins)))
def scan(target, project, only=()):
    records=[]; issues=[]; total=0; count=0
    for rel,b in inputs(target,only):
        count+=1; total+=len(b)
        if count>MAX_FILES or total>MAX_TOTAL: raise ValueError('scan budget exceeded; narrow scope')
        try: src=decode(rel,b)
        except (UnicodeError,SyntaxError,LookupError): issues.append({'path':rel,'reason':'decode_failed'}); continue
        if SECRET.search(src): issues.append({'path':rel,'reason':'possible_secret; no candidates indexed'}); continue
        units=[]
        if rel.endswith('.py'):
            try: tree=ast.parse(src)
            except (SyntaxError,ValueError,RecursionError): issues.append({'path':rel,'reason':'parse_failed'}); continue
            for n in tree.body:
                if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                    start=min([n.lineno]+[d.lineno for d in n.decorator_list]); end=n.end_lineno
                    part=''.join(src.splitlines(keepends=True)[start-1:end])
                    try: deps=globals_for(part)
                    except (SyntaxError,ValueError,RecursionError): deps=['<unresolved>']
                    deps=[d for d in deps if d!=n.name]
                    units.append((n.name,type(n).__name__,start,end,part,deps))
        else: units.append((PurePosixPath(rel).name,'file',1,len(src.splitlines()),src,['<unresolved>']))
        for name,kind,start,end,part,deps in units:
            digest=sha(part.encode('utf-8')); filehash=sha(b)
            records.append({'id':sha((project+'\0'+rel+'\0'+str(start)+'\0'+digest).encode()),'project':project,'path':rel,'name':name,'kind':kind,'category':category(name,rel),'start':start,'end':end,'sha256':digest,'file_sha256':filehash,'dependencies_hint':deps,'dependency_status':'unverified','license_status':'unverified','quality_status':'unverified','status':'candidate','source_retained':False,'observed_at':now()})
    return {'schema_version':'0.1','project':project,'files_read':count,'bytes_read':total,'assets':records,'issues':issues,'note':'Static heuristics only; no source executed, no code stored; unresolved dependencies and license must be verified.'}
def export(target, record, approval, out):
    # Explicit human-provided evidence is recorded, not independently validated.
    if record.get('status')!='candidate' or not re.fullmatch(r'[0-9a-f]{64}',record.get('id','')): raise ValueError('invalid record')
    if approval.get('asset_id')!=record['id'] or approval.get('source_sha256')!=record['file_sha256'] or approval.get('component_sha256')!=record['sha256'] or approval.get('reuse_authorized') is not True or not all(isinstance(approval.get(k),str) and approval[k].strip() for k in ('license','rights_evidence','approved_by')): raise ValueError('explicit hash-bound rights approval required')
    found=None
    for rel,b in inputs(target,[record['path']]):
        if rel==record['path']: found=b; break
    if found is None or sha(found)!=record['file_sha256']: raise ValueError('source changed or missing')
    src=decode(record['path'],found)
    if SECRET.search(src): raise ValueError('possible secret')
    part=''.join(src.splitlines(keepends=True)[record['start']-1:record['end']])
    if sha(part.encode('utf-8'))!=record['sha256']: raise ValueError('component changed')
    out=Path(out)/record['id']; out.mkdir(parents=True,exist_ok=False)
    suffix=PurePosixPath(record['path']).suffix
    (out/('component'+suffix)).write_bytes(part.encode('utf-8'))
    jsonwrite(out/'manifest.json',{'asset':record,'rights_attestation':approval,'status':'quarantined','quality_status':'unverified','reuse_ready':False,'exported_at':now()})
    return str(out)
def search(reg,q):
    q=q.casefold()
    return [a for a in reg['assets'] if q in ' '.join([a['name'],a['path'],a['category'],a['kind']]).casefold()]
def serve(reg,port):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            u=urlparse(self.path)
            if u.path=='/health': data={'status':'ok','mode':'read-only-local'}
            elif u.path=='/assets': data={'assets':search(reg,parse_qs(u.query).get('q',[''])[0])[:500]}
            else: self.send_error(404); return
            b=json.dumps(data,ensure_ascii=False).encode('utf-8')
            self.send_response(200); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(b)
    ThreadingHTTPServer(('127.0.0.1',port),Handler).serve_forever()
def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest='cmd',required=True)
    s=sub.add_parser('scan'); s.add_argument('target'); s.add_argument('--project',required=True); s.add_argument('--only',nargs='*',default=[]); s.add_argument('--out',required=True)
    for cmd in ('search','serve','export'):
        s=sub.add_parser(cmd); s.add_argument('registry')
        if cmd=='search': s.add_argument('query',nargs='?',default='')
        elif cmd=='serve': s.add_argument('--port',type=int,default=8769)
        else: s.add_argument('target'); s.add_argument('asset_id'); s.add_argument('approval'); s.add_argument('--out',required=True)
    a=p.parse_args()
    if a.cmd=='scan':
        r=scan(a.target,a.project,a.only); jsonwrite(a.out,r)
        print(json.dumps({'files':r['files_read'],'candidates':len(r['assets']),'issues':len(r['issues']),'out':a.out}))
    else:
        r=json.loads(Path(a.registry).read_text(encoding='utf-8-sig'))
        if a.cmd=='search': print(json.dumps(search(r,a.query),ensure_ascii=True,indent=2))
        elif a.cmd=='serve': serve(r,a.port)
        else: print(export(a.target,next(x for x in r['assets'] if x['id']==a.asset_id),json.loads(Path(a.approval).read_text(encoding='utf-8-sig')),a.out))
if __name__=='__main__': main()
