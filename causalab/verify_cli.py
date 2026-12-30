"""CLI for model-neutral verification, independent of the incident dashboard."""
import argparse,json,shutil,sys
from pathlib import Path
from .verifier import inspect,verify,PolicyError

def main(argv=None):
    p=argparse.ArgumentParser(prog="causalab verify")
    sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("doctor")
    i=sub.add_parser("inspect");i.add_argument("--repo",required=True)
    v=sub.add_parser("patches");v.add_argument("--repo",required=True);v.add_argument("--contract",required=True);v.add_argument("--candidate",action="append",default=[],help="SOURCE=patch-file");v.add_argument("--github-target");v.add_argument("--pr-candidate",action="append",default=[],help="SOURCE=PR-number");v.add_argument("--output",required=True);v.add_argument("--budget",type=int,default=12);v.add_argument("--base",default="HEAD");v.add_argument("--reasoner",choices=["openrouter","gemini","nebius"],default="openrouter");v.add_argument("--live-refine",action="store_true",help="explicitly send approved source and dev evidence to configured free model")
    s=sub.add_parser("status");s.add_argument("run")
    q=sub.add_parser("pr");q.add_argument("--repo",required=True);q.add_argument("--run",required=True);q.add_argument("--target",required=True);q.add_argument("--base",default="main");q.add_argument("--confirm",action="store_true",required=True)
    a=p.parse_args(argv)
    try:
        if a.cmd=="doctor":r={x:bool(shutil.which(x)) for x in ("git","bwrap","prlimit","python3","node","gh")}
        elif a.cmd=="inspect":r=inspect(a.repo)
        elif a.cmd=="pr":
            from .verify_publish import publish
            r=publish(a.repo,a.run,a.target,a.base)
        elif a.cmd=="status":r=json.loads((Path(a.run)/"receipt.json").read_text())
        else:
            candidates=[]
            for item in a.candidate:
                source,path=item.split("=",1);candidates.append({"source":source,"patch":Path(path).read_text()})
            if a.pr_candidate:
                from .verify_github import candidate
                if not a.github_target:raise PolicyError("--github-target required")
                for item in a.pr_candidate:
                    source,number=item.split("=",1);candidates.append(candidate(a.repo,a.github_target,number,source,a.base))
            cfg=json.loads(Path(a.contract).read_text());refine=None
            if a.live_refine:
                from .verify_provider import refiner
                from .verifier import config
                refine=refiner(a.repo,a.base,config(cfg),a.reasoner)
            r=verify(a.repo,cfg,candidates,a.output,a.budget,a.base,refine=refine)
        print(json.dumps(r,indent=2))
        return {"VERIFIED":0,"NOT_REPRODUCED":2,"NO_VERIFIED_REPAIR":3,"BLOCKED":4,"INCONCLUSIVE":4}.get(r.get("status"),0)
    except (PolicyError,ValueError,OSError) as e:
        print(json.dumps({"status":"INVALID","reason":str(e)}),file=sys.stderr);return 5
if __name__=="__main__":sys.exit(main())
