"""Analyze Java mains actually invoked by the selected distribution commands."""
from pathlib import Path
import collections, hashlib, json, os, re, subprocess, sys, time, urllib.request, zipfile
from concurrent.futures import ThreadPoolExecutor

os.chdir(Path(__file__).resolve().parent)
cfg=json.loads(Path(sys.argv[1]).read_text())
project=json.loads(Path(cfg["project"]).read_text())
task,=(t for t in map(json.loads,Path("../../data/vex_bench.jsonl").read_text().splitlines())
       if t["task_id"]==project["task_id"])
sha=task["commit_sha"]
T=Path("target")
work=T/("launch-"+sha)
work.mkdir(parents=True,exist_ok=True)
archive=T/("callbacks-"+sha)/"source.zip"
tree=T/(task["repo_url"].split("/")[-1]+"-"+sha)/project["module"]/"target/runtime.txt"
roots={}
commands={}
with zipfile.ZipFile(archive) as z:
    if z.comment.decode()!=sha:
        raise ValueError("Unexpected project revision")
    prefix=z.namelist()[0]
    script=z.read(prefix+cfg["launcher"]).decode()
    command=None
    for i,line in enumerate(script.splitlines(),1):
        branch=re.search(r'\$COMMAND\s*==\s*"([^"]+)"',line)
        if branch:
            command=branch[1]
        if command not in cfg["commands"] or "exec $JAVA " not in line:
            continue
        name,=re.findall(r'(?:^|\s)((?:\w+\.)+\w+)(?=\s)',line)
        commands[command]=dict(line=i,main=name)
        roots[name]="<"+name+": void main(java.lang.String[])>"
if set(commands)!=set(cfg["commands"]):
    raise ValueError(commands)

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def locate(coord):
    group,artifact,version=coord
    suffix=f"{group.replace('.','/')}/{artifact}/{version}/{artifact}-{version}.jar"
    for p in (Path.home()/".m2/repository"/suffix,T/Path(suffix).name,work/suffix):
        if p.is_file() and zipfile.is_zipfile(p):
            return p.resolve()
    p.parent.mkdir(exist_ok=True,parents=True)
    if "--fetch" not in sys.argv:
        raise FileNotFoundError(p)
    urllib.request.urlretrieve("https://repo.maven.apache.org/maven2/"+suffix,p)
    if not zipfile.is_zipfile(p):
        raise ValueError(p)
    return p.resolve()

lines=tree.read_text().splitlines()
coords=[]
for line in lines[1:]:
    f=line.lstrip("| +-\\").split()[0].split(":")
    if len(f)==5 and f[2]=="jar" and f[4] in ("compile","runtime") and f[0] in cfg["runtime_groups"]:
        coords.append((f[0],f[1],f[3]))
with ThreadPoolExecutor(max_workers=5) as pool:
    jars={":".join(c):p for c,p in zip(coords,pool.map(locate,coords))}
print("JARs",len(jars),commands,flush=True)
if "--prepare-only" in sys.argv:
    sys.exit()
start=time.monotonic()
def unique_owner(name):
    hits=[]
    for gav,p in jars.items():
        with zipfile.ZipFile(p) as z:
            if name.replace(".","/")+".class" in z.NameToInfo:
                hits.append(gav)
    gav,=hits
    return gav

export=Path("../method_attribution/candidate_export.json")
rows=[m for m in json.loads(export.read_text())["candidates"] if m["task_id"]==task["task_id"]]
eligible={m["soot_signature"]:m for m in rows if m["resolution_status"]=="VERIFIED"
          and m["maven_resolution_completeness"]=="COMPLETE" and m["owner_artifact"] in jars
          and m["osv_affected_status"]=="AFFECTED" and m["method_existence_status"]=="JAR_VERIFIED"
          and any(x["module"]==project["module_label"] and x["scope"] in ("COMPILE","RUNTIME")
                  for x in m["modules"]) and unique_owner(m["class_fqn"])==m["owner_artifact"]}
if not eligible or not roots:
    raise ValueError("Missing roots or targets")
def table(name,items):
    (work/name).write_text("".join("\t".join(row)+"\n" for row in items),encoding="utf-8")
table("locations.tsv",[(g,str(p)) for g,p in jars.items()])
table("roots.tsv",[(unique_owner(name),sig,"main") for name,sig in roots.items()])
table("sinks.tsv",[(m["owner_artifact"],s) for s,m in eligible.items()])
table("probes.tsv",[(r,) for r in project["roots"]+cfg["checkpoints"]])
table("gaps.tsv",[])
jdk=Path(os.environ["JAVA_HOME"])/"bin"
tools=Path("../sootup_poc/target/cp.txt")
if not tools.exists():
    tools=T/("callbacks-"+sha)/"tools.txt"
cp=tools.read_text().strip()
subprocess.run([jdk/"javac","-proc:none","-cp",cp,"-d",work,"Pilot.java"],check=True)
tick=time.monotonic()
subprocess.run([jdk/"java","-Xmx3g","-cp",str(work)+os.pathsep+cp,"Pilot",work],
               check=True,timeout=600)
elapsed=time.monotonic()-tick
print("JVM seconds",elapsed,flush=True)
report=dict(task=task["task_id"],revision=sha,module=lines[0],commands=commands,
            launcher=task["repo_url"]+"/blob/"+sha+"/"+cfg["launcher"],
            runtime_entries=len(lines)-1,tree_sha256=digest(tree),export_sha256=digest(export),
            classpath={g:digest(p) for g,p in jars.items()},jvm_seconds=elapsed,
            exported=len(rows),eligible=len(eligible),graphs=[],probes=[],results=[])
def split_path(s):
    return s.split(" -> ") if s else []

shared={}
for line in (work/"analysis.tsv").read_text(encoding="utf-8").splitlines():
    tag,*v=line.split("\t")
    if tag=="ASM":
        report["asm"]=dict(classes=int(v[0]),bodies=int(v[1]),seconds=float(v[2]))
    elif tag=="CHA":
        report["graphs"].append(dict(root=v[0],nodes=int(v[1]),calls=int(v[2]),
            unresolved_declarations=int(v[3]),asm_discovered=int(v[4]),seconds=float(v[5])))
    elif tag=="PROBE":
        report["probes"].append(dict(root=v[0],method=v[1],cha=split_path(v[2]),
                                     asm=split_path(v[3]),common=split_path(v[4])))
    elif tag=="COMMON":
        shared[v[0],v[1]]=split_path(v[2])
    elif tag=="RESULT":
        r,owner,sig,status,c,a,resolved=v
        path=shared[r,sig]
        if owner!=eligible[sig]["owner_artifact"]:
            raise ValueError("Owner mismatch")
        valid=(resolved=="true" and status=="CANDIDATE_REACHABLE" and
               len(path)>1 and path[0]==r and path[-1]==sig)
        report["results"].append(dict(root=r,owner=owner,signature=sig,cha=split_path(c),
            asm=split_path(a),common=path,resolved=resolved=="true",
            confirmation=eligible[sig]["vulnerability_confirmation_status"],
            status="CANDIDATE_REACHABLE" if valid else "UNVERIFIED"))
if {(r,s) for r in roots.values() for s in eligible}!={(x["root"],x["signature"]) for x in report["results"]}:
    raise ValueError("Missing root/candidate pair")
gaps=collections.defaultdict(list)
for line in (work/"gaps.tsv").read_text(encoding="utf-8").splitlines():
    engine,root,caller,callee=line.split("\t")
    gaps[engine].append((caller,callee))
report["edges_without_exact_target_body"]={}
for engine,pairs in gaps.items():
    counts=collections.Counter(t for _,t in pairs)
    report["edges_without_exact_target_body"][engine]=dict(
        pairs=len(pairs),targets=len(counts),java_namespace=sum(t.startswith("<java.") for _,t in pairs),
        frequent_targets=counts.most_common(8),examples=pairs[:4])
report["runner_seconds"]=time.monotonic()-start
Path(sys.argv[1]).with_suffix(".report.json").write_text(json.dumps(report,indent=2)+"\n")
