import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.JarFile;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import sootup.callgraph.ClassHierarchyAnalysisAlgorithm;
import sootup.core.model.SourceType;
import sootup.core.signatures.MethodSignature;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.views.JavaView;

public class Cross {
    static final String APP = "org.codehaus.plexus.archiver.tar.TarFile";
    static final String TAR = "org.apache.commons.compress.archivers.tar.";
    static final Path DIR = Path.of("target/consumer/target");
    static String signature(String owner, String name, String desc) {
        var params = Arrays.stream(Type.getArgumentTypes(desc)).map(Type::getClassName).toList();
        return "<" + owner.replace('/', '.') + ": " + Type.getReturnType(desc).getClassName()
            + " " + name + "(" + String.join(",", params) + ")>";
    }

    // Read class files directly, independently of SootUp's Jimple and call graph.
    static MethodNode method(MethodSignature m, JarFile jar) throws IOException {
        String owner = m.getDeclClassType().toString();
        String file = owner.replace('.', '/') + ".class";
        var node = new ClassNode();
        try (var in = owner.equals(APP) ? Files.newInputStream(DIR.resolve("classes").resolve(file))
                : jar.getInputStream(jar.getJarEntry(file))) {
            new ClassReader(in).accept(node, ClassReader.SKIP_FRAMES);
        }
        return node.methods.stream().filter(x -> signature(node.name,x.name,x.desc).equals(m.toString()))
            .filter(x -> x.instructions.size() > 0).findFirst().orElseThrow();
    }

    static void verify(MethodSignature from, MethodSignature to, JarFile jar) throws IOException {
        int line = -1;
        for (var ins : method(from, jar).instructions) {
            if (ins instanceof LineNumberNode l) line = l.line;
            if (ins instanceof MethodInsnNode i && signature(i.owner,i.name,i.desc).equals(to.toString())) {
                System.out.println("line " + line + " opcode=" + i.getOpcode() + " -> " + to);
                return;
            }
        }
        throw new IllegalStateException("No exact bytecode edge " + from + " -> " + to);
    }

    public static void main(String[] args) throws Exception {
        long start = System.nanoTime();
        boolean positive = args[0].equals("positive");
        String cp = Files.readString(DIR.resolve("cp.txt")).trim();
        var jars = Arrays.stream(cp.split(File.pathSeparator)).map(Path::of).toList();
        for (var j : jars) {
            if (!Files.isRegularFile(j)) throw new IOException("Missing " + j);
            System.out.println("classpath " + j.getFileName());
        }
        var target = jars.stream().filter(j -> j.endsWith("commons-compress-1.23.0.jar")).findFirst().orElseThrow();
        // Expand dependency bodies as well as consumer bodies.
        var view = new JavaView(new JavaClassPathAnalysisInputLocation(
            DIR.resolve("classes") + File.pathSeparator + cp, SourceType.Application));
        var ids = view.getIdentifierFactory();
        var root = ids.parseMethodSignature("<" + APP + ": " + (positive ?
            "java.io.InputStream getInputStream(org.apache.commons.compress.archivers.ArchiveEntry)" : "void close()") + ">");
        var sink = ids.parseMethodSignature("<" + TAR + "TarArchiveEntry: java.time.Instant parseInstantFromDecimalSeconds(java.lang.String)>");
        try (var jar = new JarFile(target.toFile())) {
            for (var m : List.of(root,sink)) {
                view.getMethod(m).orElseThrow().getBody();
                method(m,jar);
                System.out.println("resolved " + m);
            }
            long t = System.nanoTime();
            var graph = new ClassHierarchyAnalysisAlgorithm(view).initialize(List.of(root));
            long built = System.nanoTime();
            var path = Analyze.path(graph,root,sink);
            var unresolved = new TreeSet<String>();
            var missing = new TreeSet<String>();
            for (var m : graph.getMethodSignatures()) {
                if (view.getClass(m.getDeclClassType()).isEmpty()) unresolved.add(m.getDeclClassType().toString());
                else {
                    var resolved = view.getMethod(m);
                    if (resolved.isEmpty() || !resolved.get().hasBody()) missing.add(m.toString());
                    else resolved.get().getBody();
                }
            }
            System.out.println("unresolved owners=" + unresolved.size() + " " + unresolved);
            System.out.println("missing declarations/bodies=" + missing.size() + " " + missing);
            System.out.println("nodes=" + graph.getMethodSignatures().size() + " calls=" + graph.callCount());
            if (positive) {
                if (path.isEmpty()) throw new IllegalStateException("No path");
                for (int i=1; i<path.size(); i++) verify(path.get(i-1),path.get(i),jar);
            } else {
                var close = ids.parseMethodSignature("<" + TAR + "TarArchiveInputStream: void close()>");
                if (!path.isEmpty() || !graph.callTargetsFrom(root).contains(close))
                    throw new IllegalStateException("Unexpected control graph");
                verify(root,close,jar);
            }
            System.out.printf(Locale.ROOT,"graph_ms=%.2f analysis_ms=%.2f%n",(built-t)/1e6,(System.nanoTime()-start)/1e6);
            System.out.println(positive ? "PASS REACHABLE" : "PASS UNVERIFIED (no sink path)");
        }
    }
}
