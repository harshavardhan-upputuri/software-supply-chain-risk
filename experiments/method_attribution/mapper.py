"""Read public advisory prose, verify explicit mentions. No class loading or builds."""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from pathlib import Path

import requests

OSV = "https://api.osv.dev/v1/vulns/"
CENTRAL = "https://repo.maven.apache.org/maven2/"
MENTION = re.compile(r"(?<![\w$.])((?:[a-z]\w*\.)*[A-Z][\w$]*)[.#]([a-z]\w*)(\s*\(\s*\))?(?!\w)")
BARE = re.compile(r"(?<![\w$.])([a-z]\w*[A-Z]\w*)\(\)\s+method\b")
PRIMITIVES = dict(zip("VZBCSIJFD", "void boolean byte char short int long float double".split()))


def fetch(url, limit=3_000_000):
    with requests.get(url, timeout=(5, 12), stream=True, allow_redirects=False) as r:
        if r.status_code != 200:
            raise ValueError(f"HTTP {r.status_code}")
        data = bytearray()
        for chunk in r.iter_content(65536):
            data.extend(chunk)
            if len(data) > limit:
                raise ValueError("response too large")
        return bytes(data)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source(url):
    # Only retrieve prose and commit metadata from supported reference providers.
    m = re.fullmatch(r"https://github.com/([\w.-]+/[\w.-]+)/(commit|pull|issues)/([a-fA-F0-9]+)/*", url)
    if m:
        repo, kind, key = m.groups()
        endpoint = {"pull": "pulls", "commit": "commits", "issues": "issues"}[kind]
        return f"https://api.github.com/repos/{repo}/{endpoint}/{key}", kind
    if re.fullmatch(r"https://securitylab.github.com/advisories/[\w.-]+/?", url):
        return url.rstrip("/") + "/", "advisory"
    if re.fullmatch(r"https://lists.apache.org/thread/\w+", url):
        return url, "notice"
    if re.fullmatch(r"https://issues.apache.org/jira/browse/[A-Z]+-\d+", url):
        return url, "issue_page"
    if re.fullmatch(r"https://bitbucket.org/[\w.-]+/[\w.-]+/issues/\d+(/[^?#]*)?", url):
        return url, "issue_page"
    if re.fullmatch(r"https://commons.apache.org/(?:proper/)?[\w-]+/security.html", url):
        return url, "notice"


def prose(data):
    html = data.decode("utf8", "replace")
    html = re.sub(r"(?is)<(script|style|nav|footer)\b[^>]*>.*?</\1>", " ", html)
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", html)).split())


def mentions(text):
    for m in MENTION.finditer(text):
        if not m[3] and text[m.end():].lstrip().startswith("("):
            continue  # Never discard an explicit parameter list and match by name.
        if m[2] not in {"java", "class", "html", "xml", "md"} and (
                m[3] or re.search(r"\bmethod\s+$", text[max(0,m.start()-24):m.start()], re.I)):
            yield m[1], m[2], bool(m[3])
    for m in BARE.finditer(text):
        yield "", m[1], True


def typed_mentions(text):
    """Parse explicit type lists. Ignore calls with expressions or unbalanced generics."""
    for m in MENTION.finditer(text):
        if m[3]:
            continue
        args = re.match(r"\s*\(([^()]{1,1024})\)", text[m.end():m.end()+1100])
        if not args:
            continue
        erased = []
        depth = 0
        for char in args[1]:
            if char == "<":
                depth += 1
            elif char == ">":
                depth -= 1
                if depth < 0:
                    break
            elif not depth:
                erased.append(char)
        if depth:
            continue
        params = []
        for part in "".join(erased).split(","):
            part = re.sub(r"\s*\[\s*\]", "[]", part.strip())
            part = re.sub(r"\s*\.\.\.", "[]", part)
            typ = re.fullmatch(r"(?:final\s+)?((?:boolean|byte|char|short|int|long|float|double|"
                               r"(?:[a-z]\w*\.)*[A-Z][\w$]*(?:\.[A-Z][\w$]*)*)(?:\[\])*)"
                               r"(?:\s+[a-zA-Z_]\w*)?", part)
            if not typ:
                break
            params.append(typ[1])
        else:
            yield m[1], m[2], tuple(params)


def parameter_match(signature, expected):
    actual = signature.split("(", 1)[1].split(")", 1)[0]
    types = actual.split(",") if actual else []
    return len(types) == len(expected) and all(
        given == full or given == full.replace("$", ".")
        or ("." not in given and given == full.rsplit(".", 1)[-1])
        for given, full in zip(expected, types))


def maven_ranks(values):
    """Rank all boundaries together using Maven's own qualifier and numeric ordering."""
    mvn = shutil.which("mvn")
    homes = [os.getenv("MAVEN_HOME"), os.getenv("M2_HOME"),
             Path(mvn).resolve().parents[1] if mvn else None]
    lib = next((p for home in homes if home
                for p in sorted((Path(home)/"lib").glob("maven-artifact-*.jar"))), None)
    if not lib:
        raise ValueError("Maven range requires Maven installation (set MAVEN_HOME)")
    # Only Maven's installed comparator is on the classpath, never the target JAR.
    with tempfile.TemporaryDirectory() as tmp:
        helper = Path(tmp)/"Order.java"
        helper.write_text("""
import java.util.TreeSet;
import org.apache.maven.artifact.versioning.ComparableVersion;
class Order {
    public static void main(String[] args) {
        var ordered = new TreeSet<ComparableVersion>();
        for (String v : args) ordered.add(new ComparableVersion(v));
        for (String v : args) System.out.println(ordered.headSet(new ComparableVersion(v)).size());
    }
}
""", encoding="ascii")
        ranks = subprocess.check_output(["java", "-cp", str(lib), str(helper), *values],
                                        text=True, timeout=30).splitlines()
    return dict(zip(values, map(int, ranks), strict=True))


def semver_key(value):
    match = re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
                         r"(?:-([\w-]+(?:\.[\w-]+)*))?(?:\+[\w-]+(?:\.[\w-]+)*)?", value, re.ASCII)
    if not match or "_" in value:
        raise ValueError("invalid SEMVER version")
    pre = match[4]
    parts = pre.split(".") if pre else []
    if any(x.isdigit() and len(x) > 1 and x.startswith("0") for x in parts):
        raise ValueError("invalid SEMVER prerelease")
    return (*map(int, match.groups()[:3]), pre is None,
            tuple((0, int(x)) if x.isdigit() else (1, x) for x in parts))


def in_range(version, span):
    if span.get("type") not in ("ECOSYSTEM", "SEMVER"):
        return False  # Git hashes cannot be compared to Maven versions.
    events = []
    for event in span.get("events", []):
        if not isinstance(event, dict) or len(event) != 1:
            raise ValueError("invalid OSV event")
        kind, boundary = next(iter(event.items()))
        if kind not in ("introduced", "fixed", "last_affected", "limit") or not isinstance(boundary, str) or not boundary:
            raise ValueError("invalid OSV boundary")
        events.append((kind, boundary))
    if not events:
        return False
    values = sorted({version} | {v for k, v in events if (k, v) != ("introduced", "0")})
    ranks = (maven_ranks(values) if span["type"] == "ECOSYSTEM"
             else {v: semver_key(v) for v in values})
    current = ranks[version]
    active = ("introduced", "0") in events
    for kind, bound in sorted((e for e in events if e != ("introduced", "0")),
                              key=lambda e: ranks[e[1]]):
        if ranks[bound] > current:
            break
        if kind == "limit":
            return False
        if kind != "last_affected" or current > ranks[bound]:
            active = kind == "introduced"
    return active


def applies(doc, package, version):
    rows = [a for a in doc.get("affected", []) if a.get("package", {}).get("ecosystem") == "Maven"
            and a["package"].get("name") == package]
    return (any(version in a.get("versions", []) for a in rows)
            or any(in_range(version, r) for a in rows for r in a.get("ranges", [])))


def jar_input(group, artifact, version):
    relative = f"{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.jar"
    repo = Path(os.getenv("MAVEN_REPO_LOCAL") or Path.home()/".m2"/"repository")
    local = repo.expanduser().resolve()/relative
    if local.is_file():
        if not zipfile.is_zipfile(local):
            raise ValueError("invalid local Maven JAR")
        return local.as_uri(), local.read_bytes()
    url = CENTRAL + relative
    return url, fetch(url, 50_000_000)


def collect(cve, package, version, result):
    annotations = {}
    inline = {}

    def record(url, kind, data, text, **extra):
        result["sources"].append(dict(url=url, kind=kind, sha256=digest(data), **extra))
        for owner, name, empty in mentions(text):
            annotations.setdefault((owner, name, empty, ()), set()).add(url)
        for owner, name, params in typed_mentions(text):
            annotations.setdefault((owner, name, False, params), set()).add(url)
        for name in re.findall(r"\x60([a-z]\w*)\(\)\x60", text):
            inline.setdefault(name, set()).add(url)

    def osv(key):
        url = OSV + key
        data = fetch(url)
        d = json.loads(data)
        if d["id"] != key:
            raise ValueError("OSV identity mismatch")
        return url, data, d

    url, data, root = osv(cve)
    record(url, "osv", data, root.get("details", ""))
    refs = {r["url"] for r in root.get("references", [])}
    applicable = applies(root, package, version)
    for key in sorted(root.get("aliases", [])):
        if not re.fullmatch(r"GHSA-[\w-]+|CVE-\d{4}-\d+", key) or key == cve:
            continue
        try:
            url, data, d = osv(key)
        except (ValueError, KeyError, requests.RequestException) as exc:
            result["errors"].append([OSV + key, str(exc)])
            continue
        if cve not in d.get("aliases", []):
            continue
        if applies(d, package, version):
            applicable = True
        elif not (applicable and key.startswith("CVE-") and not d.get("affected")):
            continue
        record(url, "osv", data, d.get("details", ""))
        refs.update(r["url"] for r in d.get("references", []))
    result["references"] = sorted(refs)
    if not applicable:
        raise ValueError("no matching Maven package/version in OSV records")
    for ref in sorted(refs):
        pair = source(ref)
        if not pair:
            continue
        url, kind = pair
        try:
            data = fetch(url)
            extra = {}
            if kind == "commit":
                d = json.loads(data)
                text = d["commit"]["message"]
                extra = dict(revision=d["sha"], files=[f["filename"] for f in d.get("files", [])])
                extra["production_java_files"] = [
                    p for p in extra["files"] if p.endswith(".java") and "/src/main/java/" in "/" + p]
            elif kind in {"pull", "issues"}:
                d = json.loads(data)
                text = d["title"] + " " + (d.get("body") or "")
                extra = dict(merge_commit=d.get("merge_commit_sha") if d.get("merged") else None)
            else:
                text = prose(data)
                if kind == "issue_page" and url.split("/")[-1] not in text:
                    raise ValueError("issue identifier missing from static page")
                if cve not in text and kind != "issue_page":
                    raise ValueError("no CVE in static page")
                if kind == "notice" and len(set(re.findall(r"CVE-\d{4}-\d+", text))) > 1:
                    raise ValueError("multi-advisory page")
            record(url, kind, data, text, **extra)
        except (ValueError, KeyError, requests.RequestException) as exc:
            result["errors"].append([url, str(exc)])
    for (owner, name, empty, _), urls in annotations.items():
        if not owner and empty:
            urls.update(inline.get(name, ()))
    return annotations


def soot(owner, name, descriptor):
    def java(t):
        base = t.lstrip("[")
        typ = base[1:-1].replace("/", ".") if base.startswith("L") else PRIMITIVES[base]
        return typ + "[]" * (len(t) - len(base))
    args, ret = descriptor[1:].split(")")
    parts = re.findall(r"\[*(?:L[^;]+;|[ZBCSIJFD])", args)
    if "".join(parts) != args:
        raise ValueError("invalid descriptor")
    return f"<{owner}: {java(ret)} {name}({','.join(map(java,parts))})>"


def verify(jar, owner, name, empty, params=()):
    if not owner:
        return "AMBIGUOUS", "missing declaring class", []
    with zipfile.ZipFile(jar) as z:
        candidates = [p for p in z.namelist() if p.endswith(".class") and not p.startswith("META-INF/")
                      and owner in (p[:-6].replace("/", "."), p.rsplit("/", 1)[-1][:-6],
                                    p[:-6].replace("/", ".").replace("$", "."))]
        if len(candidates) != 1:
            return "AMBIGUOUS", f"{len(candidates)} exact class matches", []
        path = candidates[0]
        if any(p.startswith("META-INF/versions/") and p.endswith("/"+path) for p in z.namelist()):
            return "AMBIGUOUS", "multi-release owner", []
        binary = path[:-6].replace("/", ".")
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "Owner.class"
            file.write_bytes(z.read(path))
            lines = subprocess.check_output(["javap", "-p", "-s", str(file)], timeout=15,
                                            text=True, errors="replace").splitlines()
    descs = sorted({s.split()[-1] for i,s in enumerate(lines) if i and s.strip().startswith("descriptor: (")
                    and re.search(r"\s"+re.escape(name)+r"\(", lines[i-1])
                    and (not empty or s.split()[-1].startswith("()"))})
    if params:
        descs = [d for d in descs if parameter_match(soot(binary, name, d), params)]
    if len(descs) != 1:
        return "AMBIGUOUS", f"{len(descs)} compatible descriptors", descs
    return "CANDIDATE", "explicit mention and unique bytecode match only", [
        dict(descriptor=descs[0], signature=soot(binary, name, descs[0]))]


def documented_spelling(gav, binary, name):
    """Corroborate a capitalization difference with this release's published Javadoc."""
    group, artifact, version = gav.split(":")
    url = CENTRAL + f"{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}-javadoc.jar"
    data = fetch(url, 50_000_000)
    page = binary.replace(".", "/").replace("$", ".") + ".html"
    with zipfile.ZipFile(io.BytesIO(data)) as docs:
        if page not in docs.namelist():
            return None
        html = docs.read(page).decode("utf8", "replace")
    if not re.search(r'(?:id|name)=["\x27]' + re.escape(name) + r'[-(]', html):
        return None
    return dict(url=url, sha256=digest(data), page=page, kind="javadoc")


def alternatives(jar, gav, owner, name, empty, params):
    """Report declarations for a published symbol, without assigning a CVE to any of them."""
    with zipfile.ZipFile(jar) as z:
        paths = [p for p in z.namelist() if p.endswith(".class") and not p.startswith("META-INF/")]
        mode = "missing_owner"
        if owner:
            def spelling(path):
                binary = path[:-6].replace("/", ".")
                return (binary, binary.replace("$", "."), binary.rsplit(".", 1)[-1])
            exact = [p for p in paths if owner in spelling(p)]
            if exact:
                return {}
            paths = [p for p in paths if any(owner.casefold() == s.casefold() for s in spelling(p))]
            if len(paths) != 1:
                return {}
            mode = "case_only"
        else:
            # An ASCII method name must occur in the UTF-8 constant pool. A hit
            # alone can also be a call site, so always verify the declaration.
            if not name.isascii() or sum(z.getinfo(p).file_size for p in paths) > 100_000_000:
                return {"incomplete": "unsupported name or archive size"}
            paths = [p for p in paths if name.encode("ascii") in z.read(p)]
    if len(paths) > 32:
        return {"incomplete": "too many possible owners"}
    evidence = {"mode": mode, "declarations": []}
    for path in sorted(paths):
        binary = path[:-6].replace("/", ".")
        status, reason, matches = verify(jar, binary, name, empty, params)
        if status == "CANDIDATE":
            evidence["declarations"].extend(matches)
        elif reason.endswith("compatible descriptors"):
            evidence["declarations"].extend(
                dict(descriptor=d, signature=soot(binary, name, d)) for d in matches)
        else:
            evidence["incomplete"] = reason
        if owner and evidence["declarations"]:
            try:
                evidence["documentation"] = documented_spelling(gav, binary, name)
            except (ValueError, OSError, requests.RequestException, zipfile.BadZipFile) as exc:
                evidence["documentation_error"] = str(exc)
    return evidence


def run(line):
    result = dict(input=line, status="UNKNOWN", sources=[], methods=[], errors=[])
    try:
        cve, gav = line.split()
        group, artifact, version = gav.split(":")
        if not re.fullmatch(r"CVE-\d{4}-\d+|GHSA-[\w-]+", cve) or not all(
                re.fullmatch(r"[\w-]+(?:\.[\w-]+)*", x) for x in (group, artifact)) or not re.fullmatch(
                r"[\w-]+(?:[.+][\w-]+)*", version):
            raise ValueError("invalid CVE/GHSA or Maven coordinate")
        annotations = collect(cve, group+":"+artifact, version, result)
        url, data = jar_input(group, artifact, version)
        result.update(jar=url, sha256=digest(data))
        with tempfile.TemporaryDirectory() as tmp:
            jar = Path(tmp)/"dependency.jar"
            jar.write_bytes(data)
            kinds = {s["url"]: s["kind"] for s in result["sources"]}
            verified = {}
            for (owner, name, empty, params), urls in sorted(annotations.items()):
                status, reason, matches = verify(jar, owner, name, empty, params)
                if status == "CANDIDATE":
                    signature = matches[0]["signature"]
                    if signature in verified:
                        row = verified[signature]
                        row["sources"] = sorted(set(row["sources"]) | urls)
                        continue
                row = dict(owner=owner, name=name, empty_args=empty, parameters=list(params) or None,
                           sources=sorted(urls), status=status, reason=reason, matches=matches)
                if status == "AMBIGUOUS" and (not owner or reason == "0 exact class matches"):
                    resolution = alternatives(jar, gav, owner, name, empty, params)
                    if resolution:
                        row["symbol_resolution"] = resolution
                        if resolution.get("declarations"):
                            count = len(resolution["declarations"])
                            row["reason"] = f"{reason}; {count} possible declarations, attribution unresolved"
                result["methods"].append(row)
                if status == "CANDIDATE":
                    verified[signature] = row
            for row in result["methods"]:
                row["evidence_kinds"] = sorted({kinds[url] for url in row["sources"]})
        if result["methods"]:
            result["status"] = "CANDIDATE" if any(m["status"] == "CANDIDATE" for m in result["methods"]) else "AMBIGUOUS"
        else:
            result["reason"] = "no explicit method mention extracted"
    except (ValueError, KeyError, OSError, requests.RequestException, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        result["errors"].append(["case", str(exc)])
    return result


if __name__ == "__main__":
    with ThreadPoolExecutor(4) as pool:
        cases = filter(None, Path(sys.argv[1]).read_text().splitlines())
        print(json.dumps(list(pool.map(run, cases)), indent=2, sort_keys=True))
