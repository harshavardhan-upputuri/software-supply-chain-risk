"""Single-project direct callback validation. Classpath slice, never infer absence."""
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

os.chdir(Path(__file__).resolve().parent)
cfg = json.loads(Path(sys.argv[1]).read_text())
task, = (x for x in map(json.loads, Path("../../data/vex_bench.jsonl").read_text().splitlines())
         if x["task_id"] == cfg["task_id"])
sha = task["commit_sha"]
repo = task["repo_url"]
owner = cfg["owner"]
g,a,v = owner.split(":")
base = f"https://repo.maven.apache.org/maven2/{g.replace('.','/')}/{a}/{v}/{a}-{v}"
T = Path("target")
work = T / ("callbacks-"+sha)
work.mkdir(parents=True, exist_ok=True)
archive = work/"source.zip"
binary = T/f"{a}-{v}.jar"
sources = work/f"{a}-{v}-sources.jar"
src = T/(repo.split("/")[-1]+"-"+sha)
tree = src/cfg["module"]/"target/runtime.txt"
jdk = Path(os.environ["JAVA_HOME"])/"bin"

def run(*args, cwd=None):
    subprocess.run(list(map(str,args)), check=True, timeout=600, cwd=cwd)

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

prepare = "--prepare" in sys.argv
if prepare:
    for url, dest in [(base+".jar",binary),(base+"-sources.jar",sources),
                      (f"https://codeload.github.com/{repo.split('github.com/')[1]}/zip/{sha}",archive)]:
        urllib.request.urlretrieve(url,dest)
with zipfile.ZipFile(archive) as z:
    if z.comment.decode()!=sha:
        raise ValueError("Archive revision mismatch")
    poms = [n for n in z.namelist() if n.endswith("/pom.xml")]
    if prepare:
        z.extractall(T,poms)
    for n in poms:
        if (T/n).read_bytes()!=z.read(n):
            raise ValueError(n)
    wiring = {}
    for ref in cfg["project_evidence"]:
        file, number = ref.split("#L")
        wiring[f"{repo}/blob/{sha}/{ref}"]=z.read(src.name+"/"+file).decode().splitlines()[int(number)-1].strip()
if prepare:
    run("mvn.cmd" if os.name=="nt" else "mvn","-B","-ntp","-pl",cfg["module"],"-am",
        "org.apache.maven.plugins:maven-dependency-plugin:3.7.0:tree","-Dscope=runtime",
        "-DoutputFile=target/runtime.txt",cwd=src)

start = time.monotonic()
lines = tree.read_text().splitlines()
matches = [l.strip() for l in lines if re.search(
    re.escape(f"{g}:{a}:jar:{v}:")+r"(compile|runtime)\b",l)]
if len(matches)!=1:
    raise ValueError("Missing or ambiguous Maven owner")
with zipfile.ZipFile(binary) as z:
    props=z.read(f"META-INF/maven/{g}/{a}/pom.properties").decode().splitlines()
    if not {f"groupId={g}",f"artifactId={a}",f"version={v}"}.issubset(props):
        raise ValueError("Unexpected artifact metadata")
with zipfile.ZipFile(sources) as z:
    published=z.read(cfg["source_file"]).decode().splitlines()
export=Path("../method_attribution/candidate_export.json")
rows=[m for m in json.loads(export.read_text())["candidates"] if m["task_id"]==task["task_id"]]
eligible={m["soot_signature"]:m for m in rows if m["resolution_status"]=="VERIFIED"
          and m["maven_resolution_completeness"]=="COMPLETE" and m["owner_artifact"]==owner
          and m["osv_affected_status"]=="AFFECTED" and m["method_existence_status"]=="JAR_VERIFIED"
          and any(x["module"]==cfg["module_label"] and x["scope"] in ("COMPILE","RUNTIME")
                  for x in m["modules"])}
if not eligible or not cfg["roots"]:
    raise ValueError("Empty candidate or root set")
(work/"locations.tsv").write_text(f"{owner}\t{binary}\n")
(work/"roots.tsv").write_text("".join(f"{owner}\t{r}\tcallback\n" for r in cfg["roots"]))
(work/"sinks.tsv").write_text("".join(f"{owner}\t{s}\n" for s in eligible))
tools=Path("../sootup_poc/target/cp.txt")
if not tools.exists():
    tools=work/"tools.txt"
    run("mvn.cmd" if os.name=="nt" else "mvn","-B","-ntp","-f","../sootup_poc/pom.xml",
        "org.apache.maven.plugins:maven-dependency-plugin:3.7.0:build-classpath",
        "-Dmdep.outputFile="+str(tools.resolve()))
cp=tools.read_text().strip()
run(jdk/"javac","-proc:none","-cp",cp,"-d",work,"Pilot.java")
tick=time.monotonic()
run(jdk/"java","-Xmx3g","-cp",str(work)+os.pathsep+cp,"Pilot",work)
elapsed=time.monotonic()-tick
print("JVM",elapsed,flush=True)
report = dict(task=task["task_id"],revision=sha,module=lines[0],project_evidence=wiring,
              module_tree_sha256=digest(tree),runtime_entry=matches[0],owner=owner,
              analyzed_jars=[owner],owner_sha256=digest(binary),published_sources=base+"-sources.jar",
              sources_sha256=digest(sources),export_sha256=digest(export),exported=len(rows),
              eligible=len(eligible),jvm_seconds=elapsed,graphs=[],results=[])
sites={}
common={}
def path(value):
    return value.split(" -> ") if value else []

for line in (work/"analysis.tsv").read_text(encoding="utf-8").splitlines():
    tag,*vals=line.split("\t")
    if tag=="ASM":
        report["asm"]=dict(classes=int(vals[0]),bodies=int(vals[1]),seconds=float(vals[2]))
    elif tag=="CHA":
        report["graphs"].append(dict(root=vals[0],nodes=int(vals[1]),calls=int(vals[2]),
            unresolved=int(vals[3]),asm_discovered=int(vals[4]),seconds=float(vals[5])))
    elif tag=="STATIC":
        sites[tuple(vals[:2])]=int(vals[2])
    elif tag=="COMMON":
        common[tuple(vals[:2])]=path(vals[2])
    elif tag=="RESULT":
        root,gav,sig,raw,cha,asm,resolved=vals
        if gav!=owner or sig not in eligible:
            raise ValueError("Unexpected candidate")
        shared=common[root,sig]
        status="UNVERIFIED"
        if raw=="CANDIDATE_REACHABLE" and resolved=="true" and shared:
            status=raw
        site=sites.get((root,sig))
        proof=None
        if site and 0<site<=len(published) and shared==[root,sig]:
            name=sig.split("(")[0].split()[-1]
            clazz=sig[1:].split(":")[0].split(".")[-1]
            if clazz+"."+name+"(" in published[site-1]:
                proof=dict(file=cfg["source_file"],line=site,opcode="INVOKESTATIC")
        report["results"].append(dict(root=root,signature=sig,status=status,cha=path(cha),
            asm=path(asm),shared_path=shared,source_match=proof,
            confirmation=eligible[sig]["vulnerability_confirmation_status"]))
if {(r,s) for r in cfg["roots"] for s in eligible} != {(x["root"],x["signature"]) for x in report["results"]}:
    raise ValueError("Incomplete comparison matrix")
report["runner_seconds"]=time.monotonic()-start
Path(sys.argv[1]).with_suffix(".report.json").write_text(json.dumps(report,indent=2)+"\n")
if not any(x["source_match"] and x["status"]=="CANDIDATE_REACHABLE" for x in report["results"]):
    raise SystemExit("No positive corroborated by published source")
