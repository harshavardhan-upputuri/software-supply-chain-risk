import com.google.gson.Gson;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.JarFile;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import sootup.callgraph.*;
import sootup.core.model.SourceType;
import sootup.core.signatures.MethodSignature;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.views.JavaView;

public final class Worker {
    record Request(String classes, List<String> jars, String dependency, String root, String sink) {}
    record Result(String reason, List<String> path, List<Integer> lines, int nodes, int calls,
                  Set<String> unresolved, Set<String> missing, long graphMs, long analysisMs) {}

    static long elapsed(long start) { return (System.nanoTime() - start) / 1_000_000; }

    static List<MethodSignature> shortest(CallGraph g, MethodSignature root, MethodSignature sink) {
        var queue = new ArrayDeque<MethodSignature>();
        var prev = new HashMap<MethodSignature, MethodSignature>();
        queue.add(root);
        prev.put(root, null);
        while (!queue.isEmpty()) {
            var current = queue.remove();
            if (current.equals(sink)) {
                var path = new LinkedList<MethodSignature>();
                for (var m = sink; m != null; m = prev.get(m)) path.addFirst(m);
                return path;
            }
            for (var next : g.callTargetsFrom(current)) {
                if (!prev.containsKey(next)) {
                    prev.put(next, current);
                    queue.add(next);
                }
            }
        }
        return List.of();
    }

    static String signature(String owner, String name, String descriptor) {
        var types = Arrays.stream(Type.getArgumentTypes(descriptor)).map(Type::getClassName).toList();
        return "<" + owner.replace('/', '.') + ": " + Type.getReturnType(descriptor).getClassName()
            + " " + name + "(" + String.join(",", types) + ")>";
    }

    // Intermediate calls may cross any checked JAR. Require unique bytecode ownership.
    static MethodNode body(Request r, MethodSignature m) throws IOException {
        String resource = m.getDeclClassType().toString().replace('.', '/') + ".class";
        Path directory = Path.of(r.classes);
        Path local = directory.resolve(resource).normalize();
        if (!local.startsWith(directory)) return null;
        byte[] bytes = Files.isRegularFile(local) ? Files.readAllBytes(local) : null;
        String owner = null;
        for (String file : r.jars) {
            try (var jar = new JarFile(file)) {
                var entry = jar.getJarEntry(resource);
                if (entry == null) continue;
                if (bytes != null) return null;
                owner = file;
                try (var stream = jar.getInputStream(entry)) { bytes = stream.readAllBytes(); }
            }
        }
        if (bytes == null || (m.toString().equals(r.root) && owner != null)
                || (m.toString().equals(r.sink) && !Objects.equals(owner, r.dependency))) return null;
        var node = new ClassNode();
        new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
        return node.methods.stream().filter(n -> n.instructions.size() > 0 &&
            signature(node.name,n.name,n.desc).equals(m.toString())).findFirst().orElse(null);
    }

    static int invocation(MethodNode caller, MethodSignature target) {
        int line = 0;
        for (var instruction : caller.instructions) {
            if (instruction instanceof LineNumberNode n) line = n.line;
            if (instruction instanceof MethodInsnNode i &&
                signature(i.owner,i.name,i.desc).equals(target.toString())) return line;
        }
        return -1;
    }

    static Result analyze(Request r) throws IOException {
        long start = System.nanoTime();
        String cp = r.classes + File.pathSeparator + String.join(File.pathSeparator, r.jars);
        var view = new JavaView(new JavaClassPathAnalysisInputLocation(cp, SourceType.Application));
        var ids = view.getIdentifierFactory();
        var root = ids.parseMethodSignature(r.root);
        var sink = ids.parseMethodSignature(r.sink);
        if (!root.toString().equals(r.root) || !sink.toString().equals(r.sink))
            throw new IllegalArgumentException("Noncanonical method signature");
        var unresolved = new TreeSet<String>();
        var missing = new TreeSet<String>();
        for (var m : List.of(root, sink)) {
            var method = view.getMethod(m);
            if (method.isEmpty() || !method.get().hasBody() || body(r,m) == null) {
                if (view.getClass(m.getDeclClassType()).isEmpty()) unresolved.add(m.getDeclClassType().toString());
                missing.add(m.toString());
                return new Result(m.equals(root) ? "ENTRY_UNRESOLVED" : "SINK_UNRESOLVED",
                    List.of(), List.of(), 0, 0, unresolved, missing, 0, elapsed(start));
            }
            method.get().getBody();
        }
        long t = System.nanoTime();
        var graph = new ClassHierarchyAnalysisAlgorithm(view).initialize(List.of(root));
        long graphMs = elapsed(t);
        for (var m : graph.getMethodSignatures()) {
            if (view.getClass(m.getDeclClassType()).isEmpty()) unresolved.add(m.getDeclClassType().toString());
            else if (view.getMethod(m).filter(x -> x.hasBody()).isEmpty()) missing.add(m.toString());
        }
        var path = shortest(graph,root,sink);
        var lines = new ArrayList<Integer>();
        String reason = path.isEmpty() ? "NO_PATH" : "VERIFIED_PATH";
        for (int i = 1; i < path.size(); i++) {
            var caller = body(r,path.get(i-1));
            int line = caller == null ? -1 : invocation(caller,path.get(i));
            if (line < 0) {
                reason = "EDGE_UNVERIFIED";
                lines.clear();
                path = List.of();
                break;
            }
            lines.add(line);
        }
        return new Result(reason, path.stream().map(Object::toString).toList(), lines,
            graph.getMethodSignatures().size(), graph.callCount(), unresolved, missing, graphMs, elapsed(start));
    }

    public static void main(String[] args) throws IOException {
        var gson = new Gson();
        var request = gson.fromJson(new InputStreamReader(System.in, java.nio.charset.StandardCharsets.UTF_8), Request.class);
        System.out.println(gson.toJson(analyze(request)));
    }
}
