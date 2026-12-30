"""Phase 3 controls. No application source build or network access."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from . import pipeline as p


class EntryPointControls(TestCase):
    def test_cli_and_policy_ownership(self):
        jdk = Path(os.environ["JAVA_HOME"]) / "bin"
        tools = (p.CACHE/"vulnerability/tools.txt").read_text().strip()
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            java = work/"Controls.java"
            java.write_text(r"""
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
class Controls implements Opcodes {
    static void check(boolean ok) { if (!ok) throw new AssertionError(); }
    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        String cli = "<App: void main(java.lang.String[])>";
        String other = "<Other: void main(java.lang.String[])>";
        String callback = "<App: void doGet()>";
        String row = "application\town\t" + cli;
        Files.write(dir.resolve("methods.tsv"), List.of(row,row,"application\town\t"+other,
            "application\tdep\t<Dep: void main(java.lang.String[])>",
            "callback\tdep\t<Dep: void doPost()>","callback\town\t"+callback));
        Pilot.owners.put("App", Set.of("own"));
        Pilot.owners.put("Other", Set.of("own"));
        Pilot.owners.put("Dep", Set.of("dep"));
        Path jar = dir.resolve("classes.jar");
        try(var out = new JarOutputStream(Files.newOutputStream(jar))) {
            var c = new ClassWriter(0);
            c.visit(V17, ACC_PUBLIC, "App", null, "java/lang/Object", null);
            c.visitAnnotation("Lorg/springframework/web/bind/annotation/RestController;",true).visitEnd();
            for (String name : List.of("route","helper","hidden")) {
                var m = c.visitMethod(name.equals("hidden")?ACC_PRIVATE:ACC_PUBLIC, name, "()V",null,null);
                if (name.equals("route"))
                    m.visitAnnotation("Lorg/springframework/web/bind/annotation/GetMapping;",true).visitEnd();
                m.visitCode(); m.visitInsn(RETURN); m.visitMaxs(0,1); m.visitEnd();
            }
            c.visitEnd();
            out.putNextEntry(new JarEntry("App.class")); out.write(c.toByteArray()); out.closeEntry();
        }
        check(CentralGraph.selectRoots(dir,"own","cli",null,jar).equals(Set.of(cli,other)));
        check(CentralGraph.selectRoots(dir,"own","cli","App",jar).equals(Set.of(cli)));
        check(CentralGraph.selectRoots(dir,"own","framework",null,jar)
            .equals(Set.of(callback,"<App: void route()>")));
        check(CentralGraph.selectRoots(dir,"own","library",null,jar)
            .equals(Set.of("<App: void helper()>","<App: void route()>")));
        for (String main : List.of("Dep","Unknown","App")) {
            Pilot.owners.put("App",Set.of("own","dep"));
            try {
                CentralGraph.selectRoots(dir,"own","cli",main,jar);
                throw new AssertionError("Accepted missing or ambiguous application main");
            } catch (IllegalStateException expected) {}
        }
    }
}
""", encoding="utf8")
            subprocess.run([jdk/"javac", "-J-Xmx512m", "-proc:none", "-cp", tools, "-d", work,
                            p.ENGINE/"Pilot.java", p.HERE/"CentralGraph.java", java],
                           check=True, timeout=120)
            subprocess.run([jdk/"java", "-Xmx256m", "-cp", tmp+os.pathsep+tools, "Controls", work],
                           check=True, timeout=60)

    def test_shared_methods_missing_evidence_and_no_path(self):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            rows = "a\tapp\ta\t\nb\tapp\tb\t\na\tdep\tshared\ta\n"
            paths = ["app", "dep", "unused"]
            def read(text, counts):
                (work/"reachable.tsv").write_text(text)
                (work/"counts.tsv").write_text(counts)
                return p.read_reachability(work, paths, "app", lambda: None)
            result = read(rows, "2 3 2 3")
            self.assertEqual(result["dependencies"]["dep"]["method_count"], 1)
            self.assertEqual(result["dependencies"]["unused"]["status"], "NO_PATH_OBSERVED")
            partial = read(rows+"b\tUNKNOWN\tx\tb\n", "2 4 3 4")
            self.assertEqual(partial["dependencies"]["dep"]["status"], "CHA_PATH")
            self.assertEqual(partial["dependencies"]["unused"]["status"], "UNVERIFIED")
            self.assertIn("UNKNOWN", partial["reasons"][0])
            with self.assertRaises(ValueError):
                read(rows, "2 4 3 4")
            with self.assertRaises(ValueError):
                read(rows.replace("a\tapp", "a\tdep"), "2 3 2 3")
            # Duplicate method emitted under a second root must be rejected.
            with self.assertRaises(ValueError):
                read(rows+"b\tdep\tshared\tb\n", "2 3 2 4")
            # Mismatched root column relative to predecessor chain must be rejected.
            with self.assertRaises(ValueError):
                read(rows+"b\tdep\tchild\tshared\n", "2 4 3 4")

    def test_multi_source_bfs_matches_per_root_union(self):
        jdk = Path(os.environ["JAVA_HOME"]) / "bin"
        tools = (p.CACHE/"vulnerability/tools.txt").read_text().strip()
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            java = work/"MultiSourceControls.java"
            java.write_text(r"""
import java.util.*;
class MultiSourceControls {
    static void check(boolean ok, String msg) { if (!ok) throw new AssertionError(msg); }
    public static void main(String[] args) {
        // Overlapping roots (r1 has a longer path to target than r2) + disconnected root r3 + unreachable u.
        var edges = new LinkedHashMap<String, List<String>>();
        edges.put("r1", List.of("a", "shared"));
        edges.put("a", List.of("b"));
        edges.put("b", List.of("target"));
        edges.put("r2", List.of("target", "shared"));
        edges.put("shared", List.of("leaf"));
        edges.put("r3", List.of("iso"));
        edges.put("iso", List.of());
        edges.put("target", List.of());
        edges.put("leaf", List.of());
        edges.put("u", List.of("u2"));
        var roots = List.of("r1", "r2", "r3");

        // Compute union and minimum distances via per-root Pilot.bfs.
        var union = new HashSet<String>();
        var minDist = new HashMap<String, Integer>();
        for (String r : roots) {
            var p = Pilot.bfs(edges, r);
            union.addAll(p.keySet());
            for (String m : p.keySet()) {
                int d = 0;
                for (String cur = p.get(m); cur != null; cur = p.get(cur)) d++;
                minDist.merge(m, d, Math::min);
            }
        }

        var ms = CentralGraph.multiSourceBfs(edges, roots);
        var parents = ms.parents();
        var rootOf = ms.rootOf();
        check(parents.keySet().equals(union), "Union mismatch: " + parents.keySet() + " vs " + union);
        check(!parents.containsKey("u") && !parents.containsKey("u2"), "Unreachable nodes leaked");

        // Every reachable node must have a valid shortest witness back to its recorded root.
        for (String m : parents.keySet()) {
            int d = 0;
            String cur = m;
            while (parents.get(cur) != null) {
                String par = parents.get(cur);
                check(edges.get(par).contains(cur), "Invalid edge " + par + " -> " + cur);
                cur = par;
                d++;
            }
            check(cur.equals(rootOf.get(m)), "Root mismatch for " + m + ": " + cur + " vs " + rootOf.get(m));
            check(d == minDist.get(m), "Non-shortest witness for " + m + ": " + d + " vs " + minDist.get(m));
        }
        // r2 -> target (distance 1) beats r1 -> a -> b -> target (distance 3).
        check("r2".equals(rootOf.get("target")) && "r2".equals(parents.get("target")),
            "Expected shortest path from r2 to target");
        // Disconnected component stays attached to r3.
        check("r3".equals(rootOf.get("iso")) && "r3".equals(parents.get("iso")),
            "Expected disconnected iso attached to r3");
    }
}
""", encoding="utf8")
            subprocess.run([jdk/"javac", "-J-Xmx512m", "-proc:none", "-cp", tools, "-d", work,
                            p.ENGINE/"Pilot.java", p.HERE/"CentralGraph.java", java],
                           check=True, timeout=120)
            subprocess.run([jdk/"java", "-Xmx256m", "-cp", tmp+os.pathsep+tools, "MultiSourceControls"],
                           check=True, timeout=60)

    def test_deadline_is_not_negative_evidence(self):
        with TemporaryDirectory() as tmp, patch.object(p, "LAYER3_PREP_SECONDS", 0), patch.object(p, "LAYER3_SECONDS", 0):
            result = p.sootup(Path(tmp), {"app": None, "dep": None}, "app", None)
            self.assertEqual(result["status"], "UNVERIFIED")
            self.assertIsNone(result["dependencies"]["dep"]["method_count"])
            self.assertIn("deadline", result["reasons"][0])

    def test_inherited_method_and_platform_interface_resolution(self):
        jdk = Path(os.environ["JAVA_HOME"]) / "bin"
        tools = (p.CACHE/"vulnerability/tools.txt").read_text().strip()
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            java = work/"InheritanceControls.java"
            java.write_text(r"""
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import org.objectweb.asm.*;
import sootup.core.model.SourceType;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.views.JavaView;
class InheritanceControls implements Opcodes {
    static void check(boolean ok, String msg) { if (!ok) throw new AssertionError(msg); }
    static void addClass(JarOutputStream out, String name, byte[] bytes) throws Exception {
        out.putNextEntry(new JarEntry(name + ".class"));
        out.write(bytes);
        out.closeEntry();
    }
    static byte[] emptyCtor(String superName) {
        return null;
    }
    static void ctor(ClassWriter c, String superName) {
        var m = c.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null);
        m.visitCode();
        m.visitVarInsn(ALOAD, 0);
        m.visitMethodInsn(INVOKESPECIAL, superName, "<init>", "()V", false);
        m.visitInsn(RETURN);
        m.visitMaxs(1, 1);
        m.visitEnd();
    }
    static void voidMethod(ClassWriter c, int access, String name) {
        var m = c.visitMethod(access, name, "()V", null, null);
        if ((access & ACC_ABSTRACT) == 0) {
            m.visitCode(); m.visitInsn(RETURN); m.visitMaxs(0, 1);
        }
        m.visitEnd();
    }
    static byte[] baseJar() throws Exception {
        var baos = new java.io.ByteArrayOutputStream();
        try (var out = new JarOutputStream(baos)) {
            // depB: Base with inherited() calling leaf()
            var base = new ClassWriter(0);
            base.visit(V17, ACC_PUBLIC, "Base", null, "java/lang/Object", null);
            ctor(base, "java/lang/Object");
            var inh = base.visitMethod(ACC_PUBLIC, "inherited", "()V", null, null);
            inh.visitCode();
            inh.visitVarInsn(ALOAD, 0);
            inh.visitMethodInsn(INVOKEVIRTUAL, "Base", "leaf", "()V", false);
            inh.visitInsn(RETURN);
            inh.visitMaxs(1, 1);
            inh.visitEnd();
            voidMethod(base, ACC_PUBLIC, "leaf");
            voidMethod(base, ACC_PUBLIC, "pick");
            base.visitEnd();
            addClass(out, "Base", base.toByteArray());

            // BaseIf with default def() and default pick()
            var bif = new ClassWriter(0);
            bif.visit(V17, ACC_PUBLIC | ACC_ABSTRACT | ACC_INTERFACE, "BaseIf", null, "java/lang/Object", null);
            voidMethod(bif, ACC_PUBLIC, "def");
            voidMethod(bif, ACC_PUBLIC, "pick");
            bif.visitEnd();
            addClass(out, "BaseIf", bif.toByteArray());

            // SubIf extends BaseIf and overrides default def()
            var sif = new ClassWriter(0);
            sif.visit(V17, ACC_PUBLIC | ACC_ABSTRACT | ACC_INTERFACE, "SubIf", null, "java/lang/Object", new String[]{"BaseIf"});
            voidMethod(sif, ACC_PUBLIC, "def");
            sif.visitEnd();
            addClass(out, "SubIf", sif.toByteArray());
        }
        return baos.toByteArray();
    }
    static byte[] subJar() throws Exception {
        var baos = new java.io.ByteArrayOutputStream();
        try (var out = new JarOutputStream(baos)) {
            // depA: Sub extends Base implements SubIf
            var sub = new ClassWriter(0);
            sub.visit(V17, ACC_PUBLIC, "Sub", null, "Base", new String[]{"SubIf"});
            ctor(sub, "Base");
            sub.visitEnd();
            addClass(out, "Sub", sub.toByteArray());

            // CustomQueue extends java.util.Queue (platform interface)
            var cq = new ClassWriter(0);
            cq.visit(V17, ACC_PUBLIC | ACC_ABSTRACT | ACC_INTERFACE, "CustomQueue", null, "java/lang/Object", new String[]{"java/util/Queue"});
            cq.visitEnd();
            addClass(out, "CustomQueue", cq.toByteArray());

            // MyChecksum implements java.util.zip.Checksum (platform interface)
            var mc = new ClassWriter(0);
            mc.visit(V17, ACC_PUBLIC | ACC_ABSTRACT, "MyChecksum", null, "java/lang/Object", new String[]{"java/util/zip/Checksum"});
            ctor(mc, "java/lang/Object");
            mc.visitEnd();
            addClass(out, "MyChecksum", mc.toByteArray());
        }
        return baos.toByteArray();
    }
    static byte[] appJar() throws Exception {
        var baos = new java.io.ByteArrayOutputStream();
        try (var out = new JarOutputStream(baos)) {
            var app = new ClassWriter(0);
            app.visit(V17, ACC_PUBLIC, "App", null, "java/lang/Object", null);
            var main = app.visitMethod(ACC_PUBLIC | ACC_STATIC, "main", "([Ljava/lang/String;)V", null, null);
            main.visitCode();
            main.visitTypeInsn(NEW, "Sub");
            main.visitInsn(DUP);
            main.visitMethodInsn(INVOKESPECIAL, "Sub", "<init>", "()V", false);
            main.visitVarInsn(ASTORE, 1);
            // Call inherited method on Sub -> must resolve to Base.inherited and traverse to Base.leaf
            main.visitVarInsn(ALOAD, 1);
            main.visitMethodInsn(INVOKEVIRTUAL, "Sub", "inherited", "()V", false);
            // Call pick on Sub -> superclass Base.pick beats BaseIf.pick
            main.visitVarInsn(ALOAD, 1);
            main.visitMethodInsn(INVOKEVIRTUAL, "Sub", "pick", "()V", false);
            // Call def on Sub -> maximally-specific SubIf.def beats BaseIf.def
            main.visitVarInsn(ALOAD, 1);
            main.visitMethodInsn(INVOKEVIRTUAL, "Sub", "def", "()V", false);
            // Call platform interface methods via subinterface and implementing class
            main.visitInsn(ACONST_NULL);
            main.visitMethodInsn(INVOKEINTERFACE, "CustomQueue", "remove", "()Ljava/lang/Object;", true);
            main.visitInsn(POP);
            main.visitInsn(ACONST_NULL);
            main.visitMethodInsn(INVOKEVIRTUAL, "MyChecksum", "getValue", "()J", false);
            main.visitInsn(POP2);
            // Call genuine UNKNOWN on absent non-platform type
            main.visitMethodInsn(INVOKESTATIC, "absent/ExternalLib", "boom", "()V", false);
            main.visitInsn(RETURN);
            main.visitMaxs(2, 2);
            main.visitEnd();
            app.visitEnd();
            addClass(out, "App", app.toByteArray());
        }
        return baos.toByteArray();
    }
    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        Path app = dir.resolve("app.jar");
        Path depA = dir.resolve("depA.jar");
        Path depB = dir.resolve("depB.jar");
        Files.write(app, appJar());
        Files.write(depA, subJar());
        Files.write(depB, baseJar());
        Files.write(dir.resolve("locations.tsv"), List.of(
            "app\t" + app,
            "depA\t" + depA,
            "depB\t" + depB));
        Files.write(dir.resolve("analysis-locations.tsv"), List.of(
            "app\t" + app,
            "depA\t" + depA,
            "depB\t" + depB));

        CentralGraph.main(new String[]{dir.toString(), "app", app.toString(), "cli"});

        var seen = new HashMap<String, String>();
        for (String line : Files.readAllLines(dir.resolve("reachable.tsv"))) {
            var f = line.split("\t");
            seen.put(f[2], f[1]);
        }
        check("depB".equals(seen.get("<Base: void inherited()>")), "Expected Base.inherited owned by depB, got " + seen);
        check("depB".equals(seen.get("<Base: void leaf()>")), "Expected Base.leaf traversed & owned by depB, got " + seen);
        check(!seen.containsKey("<Sub: void inherited()>"), "Symbolic Sub.inherited should resolve to Base.inherited");
        check("depB".equals(seen.get("<Base: void pick()>")), "Expected superclass Base.pick over BaseIf.pick, got " + seen);
        check("depB".equals(seen.get("<SubIf: void def()>")), "Expected maximally-specific SubIf.def, got " + seen);
        check("INHERITED_PLATFORM".equals(seen.get("<CustomQueue: java.lang.Object remove()>")), "Expected CustomQueue.remove INHERITED_PLATFORM, got " + seen);
        check("INHERITED_PLATFORM".equals(seen.get("<MyChecksum: long getValue()>")), "Expected MyChecksum.getValue INHERITED_PLATFORM, got " + seen);
        check("UNKNOWN".equals(seen.get("<absent.ExternalLib: void boom()>")), "Expected absent.ExternalLib UNKNOWN, got " + seen);

        // Verify genuine MISSING is preserved when a classpath class has an absent non-platform superclass.
        Pilot.owners.put("BrokenChild", Set.of("depA"));
        var supertypes = Map.of("BrokenChild", Set.of("absent.MissingBase"));
        check(!CentralGraph.inheritedPlatformMethod("BrokenChild", "<BrokenChild: void missing()>", supertypes),
            "Absent non-platform base must not be classified as INHERITED_PLATFORM");

        // A1: duplicate (cls, gav) with same SHA-256 must classify as AMBIGUOUS (never IDENTICAL).
        Path ownersFile = dir.resolve("a1_owners.tsv");
        Files.writeString(ownersFile, String.join("\n",
            "DupSameJar\tdepA\taaa\tjava.lang.Object",
            "DupSameJar\tdepA\taaa\tjava.lang.Object",
            "IdentTwoJars\tdepA\tbbb\tjava.lang.Object",
            "IdentTwoJars\tdepB\tbbb\tjava.lang.Object",
            "ConflictTwoJars\tdepA\tccc\tjava.lang.Object",
            "ConflictTwoJars\tdepB\tddd\tjava.lang.Object"
        ) + "\n");
        var ownership = CentralGraph.loadClassOwnership(ownersFile);
        check("AMBIGUOUS".equals(CentralGraph.classifyOwner("DupSameJar", Set.of("depA"), ownership)),
            "Duplicate entry within one JAR must be AMBIGUOUS");
        check("IDENTICAL".equals(CentralGraph.classifyOwner("IdentTwoJars", Set.of("depA", "depB"), ownership)),
            "Identical bytecode across two JARs must be IDENTICAL");
        check("AMBIGUOUS".equals(CentralGraph.classifyOwner("ConflictTwoJars", Set.of("depA", "depB"), ownership)),
            "Conflicting bytecode across two JARs must be AMBIGUOUS");

        // A2: conflicting or duplicate-entry targets must never be expanded.
        var view = new JavaView(new JavaClassPathAnalysisInputLocation(app.toString(), SourceType.Application));
        var ids = view.getIdentifierFactory();
        check(!CentralGraph.canExpandTarget(ids.parseMethodSignature("<DupSameJar: void m()>"), ownership),
            "Duplicate-entry target must not expand");
        check(!CentralGraph.canExpandTarget(ids.parseMethodSignature("<ConflictTwoJars: void m()>"), ownership),
            "Conflicting target must not expand");
        check(CentralGraph.canExpandTarget(ids.parseMethodSignature("<IdentTwoJars: void m()>"), ownership),
            "Identical unique-bytecode target may expand");

        // A3: protected JDK method matches INHERITED_PLATFORM; third-party servlet does not.
        Pilot.owners.put("SubObj", Set.of("depA"));
        check(CentralGraph.inheritedPlatformMethod("SubObj", "<SubObj: java.lang.Object clone()>",
            Map.of("SubObj", Set.of("java.lang.Object"))),
            "Protected Object.clone() must be recognized as INHERITED_PLATFORM");
        check(!CentralGraph.inheritedPlatformMethod("SubObj", "<SubObj: void doGet(java.lang.Object,java.lang.Object)>",
            Map.of("SubObj", Set.of("javax.servlet.http.HttpServlet"))),
            "Third-party servlet class must never be treated as JDK platform class");

        // Incremental vs legacy CHA equivalence: inheritance, interfaces, polymorphism, recursion, conflicting owner.
        var eqRoots = Set.of("<App: void main(java.lang.String[])>");
        var incBuild = CentralGraph.buildCallGraph(view, eqRoots, ownership, "incremental", null, 0L);
        var legBuild = CentralGraph.buildCallGraph(view, eqRoots, ownership, "legacy", null, 0L);
        check(incBuild.edges().equals(legBuild.edges()),
            "Incremental and legacy CHA edge sets must match exactly");
        var incTrav = CentralGraph.multiSourceBfs(incBuild.edges(), eqRoots);
        var legTrav = CentralGraph.multiSourceBfs(legBuild.edges(), eqRoots);
        check(incTrav.parents().equals(legTrav.parents()),
            "Incremental and legacy shortest-path witnesses must match exactly");
        check(incTrav.rootOf().equals(legTrav.rootOf()),
            "Incremental and legacy root attributions must match exactly");

        // Static initializer (<clinit>) regression: removing duplicate resolveAllStaticInitializerCalls
        // must preserve exact <clinit> edges and match legacy CHA.
        Path clinitJar = dir.resolve("clinit.jar");
        try (var jar = new JarOutputStream(Files.newOutputStream(clinitJar))) {
            var cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "InitTarget", null, "java/lang/Object", null);
            var cl = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            cl.visitCode();
            cl.visitMethodInsn(Opcodes.INVOKESTATIC, "InitTarget", "boot", "()V", false);
            cl.visitInsn(Opcodes.RETURN);
            cl.visitMaxs(0, 0);
            cl.visitEnd();
            var bt = cw.visitMethod(Opcodes.ACC_STATIC, "boot", "()V", null, null);
            bt.visitCode();
            bt.visitInsn(Opcodes.RETURN);
            bt.visitMaxs(0, 0);
            bt.visitEnd();
            var go = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "main", "([Ljava/lang/String;)V", null, null);
            go.visitCode();
            go.visitMethodInsn(Opcodes.INVOKESTATIC, "InitTarget", "boot", "()V", false);
            go.visitInsn(Opcodes.RETURN);
            go.visitMaxs(0, 0);
            go.visitEnd();
            cw.visitEnd();
            jar.putNextEntry(new JarEntry("InitTarget.class"));
            jar.write(cw.toByteArray());
            jar.closeEntry();
        }
        Pilot.owners.put("InitTarget", Set.of("clinitApp"));
        var clinitOwnership = Map.of("InitTarget", new CentralGraph.ClassOwnership());
        clinitOwnership.get("InitTarget").gavs.add("clinitApp");
        clinitOwnership.get("InitTarget").digests.add("clinitsha");
        var clinitView = new JavaView(new JavaClassPathAnalysisInputLocation(clinitJar.toString(), SourceType.Application));
        var clinitRoots = Set.of("<InitTarget: void main(java.lang.String[])>");
        var clinitInc = CentralGraph.buildCallGraph(clinitView, clinitRoots, clinitOwnership, "incremental", null, 0L);
        var clinitLeg = CentralGraph.buildCallGraph(clinitView, clinitRoots, clinitOwnership, "legacy", null, 0L);
        check(clinitInc.edges().equals(clinitLeg.edges()),
            "Static initializer incremental and legacy edges must match exactly");
        check(clinitInc.edges().containsKey("<InitTarget: void <clinit>()>"),
            "Static initializer <clinit> must still be included via resolveAllImplicitCallsFromSourceMethod");
    }
}
""", encoding="utf8")
            subprocess.run([jdk/"javac", "-J-Xmx512m", "-proc:none", "-cp", tools, "-d", work,
                            p.ENGINE/"Pilot.java", p.HERE/"CentralGraph.java", java],
                           check=True, timeout=120)
            subprocess.run([jdk/"java", "-Xmx256m", "-cp", tmp+os.pathsep+tools, "InheritanceControls", work],
                           check=True, timeout=60)


