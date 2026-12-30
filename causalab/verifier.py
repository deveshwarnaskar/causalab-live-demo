"""Independent evaluation: external agent patches, frozen external JSON oracles, isolated replay."""
import ast, hashlib, itertools, json, os, re, shutil, signal, subprocess, tempfile, time
from pathlib import Path, PurePosixPath
ENV={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_NOSYSTEM":"1","GIT_TERMINAL_PROMPT":"0"}
class PolicyError(ValueError): pass
def sha(x):
    return hashlib.sha256(x if isinstance(x,bytes) else json.dumps(x,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def git(repo,*args,data=None):
    p=subprocess.run(["git","-C",str(repo),*args],input=data,capture_output=True,env=ENV,timeout=25)
    if p.returncode: raise PolicyError("git "+args[0]+" refused")
    return p.stdout
def path_ok(p):
    return isinstance(p,str) and re.fullmatch(r"[A-Za-z0-9_ ./-]{1,240}",p) and not p.startswith("/") and all(x and not x.startswith(".") for x in p.split("/"))
def snapshot(repo,base,dst):
    size=0; paths=[]
    for row in filter(None,git(repo,"ls-tree","-rz",base).split(b"\0")):
        meta,raw=row.split(b"\t",1);mode,typ,oid=meta.decode().split();name=raw.decode()
        p=PurePosixPath(name)
        if p.is_absolute() or ".." in p.parts or ".git" in p.parts or mode not in ("100644","100755") or typ!="blob": raise PolicyError("unsupported tree object")
        if any(x==".env" or x.startswith(".env.") or x in (".ssh",".aws") for x in p.parts): raise PolicyError("secret-like tracked file")
        size+=int(git(repo,"cat-file","-s",oid))
        if size>24*1024*1024 or len(paths)>=1000: raise PolicyError("tree budget exceeded")
        target=dst/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(git(repo,"cat-file","blob",oid));paths.append(name)
    return paths
def config(c):
    if not isinstance(c,dict) or c.get("version")!=1: raise PolicyError("contract version 1 required")
    allowed=c.get("allow_paths",[])
    if not isinstance(allowed,list) or not 1<=len(allowed)<=30: raise PolicyError("exact allow_paths required")
    for p in allowed:
        if not path_ok(p) or not p.endswith((".py",".js",".mjs")) or any(x.lower() in ("tests","test","contracts","ci","security") for x in p.split("/")) or Path(p).name.startswith(("test_","conftest")): raise PolicyError("non-source or protected path")
    if c.get("entry") not in allowed or c.get("runtime") not in ("python","node"): raise PolicyError("invalid entry/runtime")
    if (c["runtime"]=="python")!=c["entry"].endswith(".py"): raise PolicyError("runtime mismatch")
    cases=c.get("cases",[])
    if not isinstance(cases,list) or not 4<=len(cases)<=30: raise PolicyError("4-30 cases required")
    ids=set();inputs=set();groups=[]
    for t in cases:
        if not isinstance(t,dict) or not isinstance(t.get("id"),str) or t["id"] in ids or t.get("group") not in ("repro","regression","holdout") or "input" not in t or "expected" not in t: raise PolicyError("bad case")
        h=sha(t["input"])
        if h in inputs: raise PolicyError("duplicate input")
        ids.add(t["id"]);inputs.add(h);groups.append(t["group"])
    if set(groups)!={"repro","regression","holdout"} or groups.count("holdout")<2 or len(json.dumps(c))>131072: raise PolicyError("incomplete contract")
    return c
def inspect(repo,base="HEAD"):
    base=git(repo,"rev-parse","--verify",base+"^{commit}").decode().strip()
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);files=snapshot(repo,base,root);syms=[]
        for f in files:
            if f.endswith(".py"):
                try: t=ast.parse((root/f).read_text())
                except (SyntaxError,UnicodeError): continue
                syms.extend({"file":f,"symbol":n.name,"line":n.lineno} for n in ast.walk(t) if isinstance(n,(ast.FunctionDef,ast.ClassDef,ast.AsyncFunctionDef)))
    return {"baseline":base,"files":files,"symbols":syms[:500]}
def apply(root,patch,allowed):
    if not isinstance(patch,str) or not patch or len(patch.encode())>131072 or "\0" in patch or re.search(r"(?m)^(?:GIT binary patch|Binary files |new file mode|deleted file mode|old mode|new mode|rename |copy |similarity index|dissimilarity index)",patch): raise PolicyError("invalid patch")
    data=patch.encode();changed=[]
    for row in filter(None,git(root,"apply","--numstat","-z",data=data).split(b"\0")):
        a,d,f=row.decode().split("\t",2)
        if not a.isdigit() or not d.isdigit() or f not in allowed or f in changed or not (root/f).is_file(): raise PolicyError("outside approved scope or overlapping file")
        changed.append(f)
    if not changed: raise PolicyError("empty patch")
    before={str(p.relative_to(root)):sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}
    git(root,"apply","--check",data=data);git(root,"apply",data=data)
    after={str(p.relative_to(root)):sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}
    if sorted(k for k in before.keys()|after.keys() if before.get(k)!=after.get(k))!=sorted(changed): raise PolicyError("unexpected changes")
    return changed
def sandbox(root,cfg,case):
    if not shutil.which("bwrap") or not shutil.which("prlimit"): raise PolicyError("sandbox unavailable: no fallback")
    runtime=["/usr/bin/python3","-B"] if cfg["runtime"]=="python" else ["/usr/bin/node","--max-old-space-size=128"]
    cmd=["bwrap","--unshare-all","--cap-drop","ALL","--die-with-parent","--new-session","--clearenv","--ro-bind","/usr","/usr","--symlink","usr/bin","/bin","--symlink","usr/lib","/lib","--symlink","usr/lib64","/lib64","--proc","/proc","--dev","/dev","--size","16777216","--tmpfs","/tmp","--ro-bind",str(root),"/app","--chdir","/app","--setenv","PATH","/usr/bin:/bin","--setenv","HOME","/tmp","--setenv","PYTHONNOUSERSITE","1","--","/usr/bin/prlimit","--cpu=3","--fsize=65536","--nofile=64","--nproc=64","--as=2147483648","--",*runtime,"/app/"+cfg["entry"]]
    start=time.monotonic()
    with tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as err:
        p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=out,stderr=err,env=ENV,start_new_session=True)
        try:p.communicate(json.dumps(case["input"]).encode(),timeout=6)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL);p.wait()
            return {"id":case["id"],"group":case["group"],"outcome":"error","reason":"timeout"}
        out.seek(0);err.seek(0);data=out.read(65537);errors=err.read(65537)
    r={"id":case["id"],"group":case["group"],"exit":p.returncode,"ms":round((time.monotonic()-start)*1000,2),"stdout_sha":sha(data),"stderr_sha":sha(errors)}
    if p.returncode or len(data)>65536 or len(errors)>65536:return dict(r,outcome="error",reason="runtime/output failure")
    try: observed=json.loads(data)
    except (ValueError,UnicodeError):return dict(r,outcome="error",reason="invalid JSON")
    return dict(r,outcome="pass" if sha(observed)==sha(case["expected"]) else "mismatch",observed=observed,expected=case["expected"])
def write(path,obj):
    tmp=path.with_suffix(".tmp");tmp.write_text(json.dumps(obj,indent=2,sort_keys=True));tmp.replace(path)
def verify(repo,raw,candidates,output,budget=12,base="HEAD",refine=None,event=None,generate=None):
    cfg=config(raw)
    if not isinstance(budget,int) or not 1<=budget<=12 or not isinstance(candidates,list) or not (0 if generate else 1)<=len(candidates)<=6:raise PolicyError("bounded candidates/trials required")
    repo=Path(repo).resolve();base=git(repo,"rev-parse","--verify",base+"^{commit}").decode().strip()
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    r={"schema":1,"baseline":base,"contract_sha":sha(cfg),"status":"RUNNING","trials":[],"events":[],"scope":"owner-approved external JSON oracle; isolated replay, not production proof"}
    def emit(state,detail):
        e={"state":state,"detail":detail,"at":time.time()};r["events"].append(e);write(output/"receipt.json",r)
        if event:event(e)
    def finish(state):
        r["status"]=state;emit(state,"No deployment performed");return r
    def trial(patch,cases):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);paths=snapshot(repo,base,root)
            if any(a not in paths for a in cfg["allow_paths"]):raise PolicyError("approved source missing")
            touched=apply(root,patch,cfg["allow_paths"]) if patch else []
            return touched,[sandbox(root,cfg,t) for t in cases]
    try:
        dev=[t for t in cfg["cases"] if t["group"]!="holdout"]
        emit("REPRODUCING","Two frozen baseline runs")
        bas=[trial(None,dev)[1] for _ in range(2)];r["baseline_runs"]=bas
        sig=[[t["outcome"] for t in run] for run in bas]
        if sig[0]!=sig[1] or "error" in sig[0] or any(t["outcome"]!="pass" for t in bas[0] if t["group"]=="regression"):return finish("INCONCLUSIVE")
        if not any(t["outcome"]=="mismatch" and t["group"]=="repro" for t in bas[0]):return finish("NOT_REPRODUCED")
        if generate:
            emit("HYPOTHESIZING","Inspect approved source and baseline counterexamples")
            proposed=generate(bas[0])
            r["generation"]=getattr(generate,"telemetry",{"mode":"callback"})
            if not isinstance(proposed,list):return finish("BLOCKED")
            candidates=candidates+proposed[:max(0,6-len(candidates))]
            if not candidates:return finish("BLOCKED")
        pool=[]
        for c in candidates:
            if not isinstance(c,dict) or c.get("source") not in ("Claude","GPT","Gemini","Nemotron","internal","human","unknown","live") or not isinstance(c.get("patch"),str):raise PolicyError("invalid candidate")
            pool.append(dict(source=c["source"],patch=c["patch"],parents=[],origin=c.get("origin")))
        for a,b in itertools.combinations(pool[:],2):
            if len(pool)>=budget:break
            pool.append(dict(source="composition",patch=a["patch"].rstrip()+"\n"+b["patch"],parents=[sha(a["patch"].encode()),sha(b["patch"].encode())]))
        seen=set();finalists=[];refined=False
        emit("EXPERIMENTING","Full candidates and bounded compatible pairs")
        while pool and len(r["trials"])<budget:
            c=pool.pop(0);h=sha(c["patch"].encode())
            if h in seen:continue
            seen.add(h);rec=dict(patch_sha=h,source=c["source"],parents=c["parents"],origin=c.get("origin"))
            try:
                touched,results=trial(c["patch"],dev)
                rec.update(paths=touched,dev=results,status="PROVISIONAL" if all(t["outcome"]=="pass" for t in results) else "REJECTED")
                if rec["status"]=="PROVISIONAL":finalists.append((len(c["patch"]),h,c,rec))
                elif refine and not refined and len(r["trials"])+1<budget:
                    refined=True
                    new=refine(c,results)
                    r["refinement"]=getattr(refine,"telemetry",{"proposal":"returned" if new else "unavailable"})
                    if isinstance(new,str) and new:pool.append(dict(source="live",patch=new,parents=[h]))
            except (PolicyError,ValueError,subprocess.SubprocessError) as ex:rec.update(status="REJECTED",reason=str(ex)[:200])
            r["trials"].append(rec);(output/(h+".patch")).write_text(c["patch"]);emit("TRIAL",rec["status"]+" "+h[:12])
        emit("VERIFYING","Repeat full contract including owner-only holdout")
        for _,h,c,rec in sorted(finalists,key=lambda v:(v[0],v[1])):
            rec["final_runs"]=[trial(c["patch"],cfg["cases"])[1] for _ in range(2)]
            if all(t["outcome"]=="pass" for run in rec["final_runs"] for t in run):
                rec["status"]="VERIFIED"
                if "selected" not in r:
                    r["selected"]=h;(output/"verified.patch").write_text(c["patch"]);write(output/"contract.json",cfg)
                emit("TRIAL","Holdout verified "+h[:12]);continue
            rec["status"]="REJECTED_HOLDOUT";emit("TRIAL","Holdout rejected "+h[:12])
        return finish("VERIFIED" if "selected" in r else "NO_VERIFIED_REPAIR")
    except (PolicyError,OSError,subprocess.SubprocessError) as ex:r["error"]=str(ex)[:300];return finish("BLOCKED")
