"""One explicit task, one Maven module. No app or benchmark runner imports."""
import argparse, hashlib, json, os, subprocess, time, urllib.request, zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
os.chdir(HERE)
T = Path("target")
T.mkdir(exist_ok=True)
parser = argparse.ArgumentParser()
parser.add_argument("config", type=Path)
parser.add_argument("--prepare", action="store_true", help="fetch source and resolve Maven trees")
parser.add_argument("--reuse-build", action="store_true", help="use existing local compiled output")
args = parser.parse_args()
cfg = json.loads(args.config.read_text())
task, = [t for t in map(json.loads, Path("../../data/vex_bench.jsonl").read_text().splitlines())
         if t["task_id"] == cfg["task_id"]]
sha = task["commit_sha"]
repo = task["repo_url"].removeprefix("https://github.com/")
src = T / (repo.split("/")[-1]+"-"+sha)
module = cfg["module"]
home = Path(os.environ["JAVA_HOME"])/"bin"
def run(*cmd, cwd=None):
    subprocess.run(list(map(str,cmd)), cwd=cwd, check=True, timeout=600)

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def tree(mod, name="tree"):
    lines = (src/mod/f"target/{name}.txt").read_text().splitlines()
    coords = []
    for line in lines:
        fields = line.lstrip("| +-\\").split()[0].split(":")
        if len(fields) not in (4,5) or fields[2] != "jar" or (
                len(fields)==5 and fields[4] not in ("runtime","compile","provided")):
            raise ValueError(line)
        coords.append((fields[0],fields[1],fields[3]))
    return coords

start = time.monotonic()
archive = T/"source.zip"
if args.prepare:
    urllib.request.urlretrieve(f"https://codeload.github.com/{repo}/zip/{sha}", archive)
with zipfile.ZipFile(archive) as z:
    if z.comment.decode() != sha:
        raise ValueError("wrong revision")
    if args.prepare:
        z.extractall(T,[n for n in z.namelist() if n.endswith("/pom.xml") or
                        any(n.startswith(f"{src.name}/{m}/src/main/java/") for m in cfg["reactor"])])
    if args.prepare:
        for scope,name in [("runtime","tree"),("compile","compile")]:
            run("mvn.cmd" if os.name=="nt" else "mvn", "-B","-ntp","-pl",module,"-am",
                "org.apache.maven.plugins:maven-dependency-plugin:3.7.0:tree",
                f"-Dscope={scope}",f"-DoutputFile=target/{name}.txt",cwd=src)
    outputs = {}
    def location(coord):
        g,a,v = coord
        p = outputs.get(coord, Path.home()/".m2/repository"/g.replace(".","/")/a/v/f"{a}-{v}.jar")
        if not p.exists():
            raise FileNotFoundError(p)
        return p

    def cp(paths):
        return os.pathsep.join(map(str,paths))

    for mod in cfg["reactor"]:
        own,*deps = tree(mod, "compile")
        files = [n for n in z.namelist() if n.startswith(f"{src.name}/{mod}/src/main/java/")
                 and n.endswith(".java")]
        if not files:
            raise ValueError(mod)
        out = T/"compiled"/sha/own[1]
        out.mkdir(parents=True,exist_ok=True)
        listing = T/"sources.txt"
        for n in files:
            if (T/n).read_bytes()!=z.read(n):
                raise ValueError(n)
        listing.write_text("\n".join('"target/'+n+'"' for n in files))
        if not args.reuse_build or not any(out.rglob("*.class")):
            run(home/"javac","-source",cfg["release"],"-target",cfg["release"],
                *cfg.get("compiler_args",[]),"-encoding","UTF-8","-proc:none",
                "-cp",cp(map(location,deps)),"-d",out,"@"+str(listing))
        outputs[own]=out
        print(mod,len(files),flush=True)

classpath = {":".join(c): location(c) for c in tree(module)}
root_gav = next(iter(classpath))
for p in classpath.values():
    if p.is_dir() and not any(p.rglob("*.class")):
        raise ValueError(f"Missing build for {p}")
def table(name, pairs):
    (T/name).write_text("".join(f"{a}\t{b}\n" for a,b in pairs),encoding="utf-8")

export = Path("../method_attribution/candidate_export.json")
rows = [m for m in json.loads(export.read_text())["candidates"] if m["task_id"] == task["task_id"]]
eligible = {}
for m in rows:
    if (m["resolution_status"]=="VERIFIED" and m["maven_resolution_completeness"]=="COMPLETE"
        and m["method_existence_status"]=="JAR_VERIFIED" and m["osv_affected_status"]=="AFFECTED"
        and m["owner_artifact"] in classpath and any(x["module"]==cfg["module_label"]
        and x["scope"] in ("COMPILE","RUNTIME") for x in m.get("modules",[]))):
        eligible[m["owner_artifact"],m["soot_signature"]] = m
if not eligible or not cfg["roots"]:
    raise ValueError("No eligible candidates or roots")
table("locations.tsv",classpath.items())
table("roots.tsv",[(root_gav,r) for r in cfg["roots"]])
table("sinks.tsv",eligible)
tool_cp=Path("../sootup_poc/target/cp.txt")
if not tool_cp.is_file():
    run("mvn.cmd" if os.name=="nt" else "mvn","-B","-ntp","-f","../sootup_poc/pom.xml",
        "org.apache.maven.plugins:maven-dependency-plugin:3.7.0:build-classpath",
        "-Dmdep.outputFile="+str((T/"tools.txt").resolve()))
    tool_cp=T/"tools.txt"
tools = tool_cp.read_text().strip()
run(home/"javac","-proc:none","-cp",tools,"-d",T,"Pilot.java")
analysis = time.monotonic()
run(home/"java","-Xmx3g","-cp",cp([T,tools]),"Pilot")
jvm=time.monotonic()-analysis
report = dict(task_id=task["task_id"], revision=sha, module=root_gav,
              source_sha256=digest(archive), export_sha256=digest(export),
              roots={sig:task["repo_url"]+"/blob/"+sha+"/"+url for sig,url in cfg["roots"].items()},
              runtime_classpath={gav:(digest(p) if p.is_file() else
                  {"reactor":str(p.name),"classes":len(list(p.rglob("*.class")))})
                  for gav,p in classpath.items()},
              exported=len(rows), eligible=len(eligible), jvm_seconds=jvm,
              graphs=[], controls=[], results=[], missing={})
def path(s):
    return s.split(" -> ") if s else []
for line in (T/"analysis.tsv").read_text(encoding="utf-8").splitlines():
    tag,*v=line.split("\t")
    if tag=="ASM":
        report["asm"]=dict(classes=int(v[0]),bodies=int(v[1]),seconds=float(v[2]))
    elif tag=="MISSING":
        report["missing"].setdefault(v[0],[]).append(v[1])
    elif tag=="CHA":
        report["graphs"].append(dict(root=v[0],nodes=int(v[1]),edges=int(v[2]),
            unresolved=int(v[3]),asm_discovered=int(v[4]),seconds=float(v[5])))
    elif tag=="CONTROL":
        report["controls"].append(dict(root=v[0],cha=path(v[1]),asm=path(v[2])))
    elif tag=="RESULT":
        root,owner,sig,status,c,a,resolved=v
        report["results"].append(dict(root=root,owner=owner,signature=sig,status=status,
            cha=path(c),asm=path(a),resolved=resolved=="true",
            confirmation=eligible[owner,sig]["vulnerability_confirmation_status"]))
expected={(r,g,s) for r in cfg["roots"] for g,s in eligible}
if expected!={(x["root"],x["owner"],x["signature"]) for x in report["results"]}:
    raise ValueError("Incomplete result matrix")
report["runner_seconds"]=time.monotonic()-start
Path("report.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print("JVM seconds",jvm)
