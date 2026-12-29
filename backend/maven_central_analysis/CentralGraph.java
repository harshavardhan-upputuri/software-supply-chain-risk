import java.io.File;
import java.lang.reflect.Modifier;
import java.nio.file.*;
import java.util.*;
import java.util.jar.JarFile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.*;
import sootup.callgraph.ClassHierarchyAnalysisAlgorithm;
import sootup.core.model.SourceType;
import sootup.core.signatures.MethodSignature;
import sootup.core.signatures.MethodSubSignature;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.JavaSootClass;
import sootup.java.core.JavaSootMethod;
import sootup.java.core.types.JavaClassType;
import sootup.java.core.views.JavaView;

/** Offline CHA over the application and its Maven-ordered runtime JARs. */
public class CentralGraph {
    static final int MAX_ROOTS = 512;
    static final long MAX_ROWS = 1_000_000;

    // SootUp loads classes lazily. Time the existing hook without forcing resolution.
    static final class ProfiledView extends JavaView {
        volatile long classNanos, calls;
        ProfiledView(JavaClassPathAnalysisInputLocation location) { super(location); }
        @Override protected synchronized sootup.java.core.JavaSootClass buildClassFrom(
                sootup.core.frontend.AbstractClassSource source) {
            long start = System.nanoTime();
            try { return super.buildClassFrom(source); }
            finally { classNanos += System.nanoTime() - start; calls++; }
        }
    }

    static synchronized void mark(Path file, long start, String phase, ProfiledView view)
            throws java.io.IOException {
        Files.writeString(file, phase + "\t" + (System.nanoTime() - start) + "\t"
                + (view == null ? 0 : view.classNanos) + "\t" + (view == null ? 0 : view.calls)
                + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    static boolean annotated(List<AnnotationNode> annotations, String pattern) {
        return annotations != null && annotations.stream().anyMatch(a -> a.desc.matches(pattern));
    }

    static boolean candidate(String policy, ClassNode cls, MethodNode m) {
        if ((m.access & (Opcodes.ACC_SYNTHETIC | Opcodes.ACC_BRIDGE | Opcodes.ACC_ABSTRACT
                | Opcodes.ACC_NATIVE)) != 0 || m.name.startsWith("<")) return false;
        boolean visible = (m.access & Opcodes.ACC_PUBLIC) != 0;
        if (policy.equals("library"))
            return visible && (cls.access & Opcodes.ACC_PUBLIC) != 0
                    && !(m.name.equals("main") && m.desc.equals("([Ljava/lang/String;)V"));
        if (!policy.equals("framework") || (m.access & (Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC)) != 0)
            return false;
        boolean spring = annotated(cls.visibleAnnotations,
                "Lorg/springframework/(stereotype/Controller|web/bind/annotation/RestController);")
                && annotated(m.visibleAnnotations,
                "Lorg/springframework/web/bind/annotation/(Request|Get|Post|Put|Delete|Patch)Mapping;");
        boolean rest = visible && annotated(cls.visibleAnnotations, "L(javax|jakarta)/ws/rs/Path;")
                && annotated(m.visibleAnnotations, "L(javax|jakarta)/ws/rs/(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS);");
        return spring || rest;
    }

    static Set<String> selectRoots(Path dir, String own, String policy, String main, Path application)
            throws Exception {
        var roots = new TreeSet<String>();
        if (!Set.of("cli", "framework", "library").contains(policy))
            throw new IllegalArgumentException("Unknown entry policy " + policy);
        for (String line : Files.readAllLines(dir.resolve("methods.tsv"))) {
            var parts = line.split("\t");
            if (!parts[1].equals(own)) continue;
            if (policy.equals("cli") && parts[0].equals("application")
                    && (main == null || parts[2].startsWith("<" + main.trim() + ":")))
                roots.add(parts[2]);
            if (policy.equals("framework") && parts[0].equals("callback")) roots.add(parts[2]);
        }
        // Only inspect the application's JDK-effective classes for non-CLI policies.
        if (!policy.equals("cli")) try (var jar = new JarFile(application.toFile())) {
            for (var entry : Collections.list(jar.entries())) {
                if (!entry.getName().endsWith(".class")) continue;
                var cls = new ClassNode();
                try (var stream = jar.getInputStream(entry)) {
                    new ClassReader(stream).accept(cls, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG);
                }
                for (var m : cls.methods) if (candidate(policy, cls, m))
                    roots.add(Pilot.signature(cls.name, m.name, m.desc));
                if (roots.size() > MAX_ROOTS) break;
            }
        }
        for (String root : roots) {
            String cls = root.substring(1, root.indexOf(':'));
            if (!Set.of(own).equals(Pilot.owners.get(cls)))
                throw new IllegalStateException("Ambiguous or non-application root " + root);
        }
        if (roots.isEmpty()) throw new IllegalStateException("No verified " + policy + " entry point");
        if (roots.size() > MAX_ROOTS) throw new IllegalStateException("Entry point limit exceeded: " + MAX_ROOTS);
        return roots;
    }

    static Map<String, Set<String>> loadClassDigests(Path ownersFile) throws java.io.IOException {
        var digests = new HashMap<String, Set<String>>();
        for (String row : Files.readAllLines(ownersFile)) {
            var fields = row.split("\t");
            if (fields.length > 2) {
                digests.computeIfAbsent(fields[0], k -> new HashSet<>()).add(fields[2]);
            }
        }
        return digests;
    }

    static Map<String, Set<String>> loadSupertypes(Path ownersFile) throws java.io.IOException {
        var supertypes = new HashMap<String, Set<String>>();
        for (String row : Files.readAllLines(ownersFile)) {
            var fields = row.split("\t");
            if (fields.length > 3) {
                var parents = new LinkedHashSet<String>();
                for (int i = 3; i < fields.length; i++) parents.add(fields[i]);
                supertypes.put(fields[0], parents);
            }
        }
        return supertypes;
    }

    // Resolve a symbolic method reference across classpath types using JVMS §5.4.3.3 / §5.4.3.4:
    // self -> superclass chain (classes only) -> maximally-specific superinterface method.
    static Optional<MethodSignature> resolveClasspathMethod(JavaView view, MethodSignature sig) {
        var clsOpt = view.getClass(sig.getDeclClassType());
        if (clsOpt.isEmpty()) return Optional.empty();
        JavaSootClass start = clsOpt.get();
        MethodSubSignature subSig = sig.getSubSignature();
        var direct = start.getMethod(subSig);
        if (direct.isPresent()) return Optional.of(direct.get().getSignature());
        if (subSig.getName().startsWith("<")) return Optional.empty();

        var classChain = new ArrayList<JavaSootClass>();
        classChain.add(start);
        if (!start.isInterface()) {
            var seenClasses = new HashSet<String>();
            seenClasses.add(start.getType().getFullyQualifiedName());
            Optional<JavaClassType> supOpt = start.getSuperclass();
            while (supOpt.isPresent()) {
                JavaClassType supType = supOpt.get();
                String supName = supType.getFullyQualifiedName();
                if (!seenClasses.add(supName) || !Pilot.owners.containsKey(supName)) break;
                var supClassOpt = view.getClass(supType);
                if (supClassOpt.isEmpty()) break;
                JavaSootClass supClass = supClassOpt.get();
                var found = supClass.getMethod(subSig);
                if (found.isPresent()) return Optional.of(found.get().getSignature());
                classChain.add(supClass);
                supOpt = supClass.getSuperclass();
            }
        }

        // Collect reachable classpath superinterfaces and their direct classpath superinterfaces.
        var queue = new ArrayDeque<JavaSootClass>();
        var visitedIfaces = new HashSet<String>();
        var superIfaces = new HashMap<String, Set<String>>();
        var candidates = new TreeMap<String, JavaSootMethod>();
        for (JavaSootClass c : classChain) {
            for (var ifType : c.getInterfaces()) {
                String ifName = ifType.getFullyQualifiedName();
                if (!Pilot.owners.containsKey(ifName) || !visitedIfaces.add(ifName)) continue;
                var ifOpt = view.getClass(ifType);
                if (ifOpt.isPresent()) queue.add(ifOpt.get());
            }
        }
        while (!queue.isEmpty()) {
            JavaSootClass iface = queue.remove();
            String ifName = iface.getType().getFullyQualifiedName();
            var found = iface.getMethod(subSig);
            if (found.isPresent()) {
                JavaSootMethod m = found.get();
                if (!m.isPrivate() && !m.isStatic()) candidates.put(ifName, m);
            }
            var parents = new HashSet<String>();
            for (var parentType : iface.getInterfaces()) {
                String parentName = parentType.getFullyQualifiedName();
                if (!Pilot.owners.containsKey(parentName)) continue;
                parents.add(parentName);
                if (visitedIfaces.add(parentName)) {
                    var parentOpt = view.getClass(parentType);
                    if (parentOpt.isPresent()) queue.add(parentOpt.get());
                }
            }
            superIfaces.put(ifName, parents);
        }
        if (candidates.isEmpty()) return Optional.empty();

        // Keep only maximally-specific candidates (no strict subinterface also in candidates).
        var shadowed = new HashSet<String>();
        for (String c : candidates.keySet()) {
            var q = new ArrayDeque<String>(superIfaces.getOrDefault(c, Set.of()));
            var seen = new HashSet<String>(q);
            while (!q.isEmpty()) {
                String ancestor = q.remove();
                if (candidates.containsKey(ancestor)) shadowed.add(ancestor);
                for (String next : superIfaces.getOrDefault(ancestor, Set.of())) {
                    if (seen.add(next)) q.add(next);
                }
            }
        }
        var maximalConcrete = new ArrayList<JavaSootMethod>();
        JavaSootMethod firstAbstract = null;
        for (var entry : candidates.entrySet()) {
            if (shadowed.contains(entry.getKey())) continue;
            JavaSootMethod m = entry.getValue();
            if (!m.isAbstract()) maximalConcrete.add(m);
            else if (firstAbstract == null) firstAbstract = m;
        }
        if (maximalConcrete.size() == 1) return Optional.of(maximalConcrete.get(0).getSignature());
        if (maximalConcrete.size() > 1) return Optional.empty();
        return Optional.ofNullable(firstAbstract).map(JavaSootMethod::getSignature);
    }

    // A symbolic owner can be an application subclass or subinterface of a platform type.
    // Inspect only public non-static JDK methods, never load the application into this JVM.
    static boolean inheritedPlatformMethod(String cls, String sig, Map<String, Set<String>> supertypes)
            throws ClassNotFoundException {
        var queue = new ArrayDeque<String>();
        var seen = new HashSet<String>();
        queue.add(cls);
        seen.add(cls);
        String owner = sig.substring(1, sig.indexOf(':'));
        while (!queue.isEmpty()) {
            String current = queue.remove();
            var parents = supertypes.get(current);
            if (parents != null) {
                for (String parent : parents) {
                    if (seen.add(parent)) queue.add(parent);
                }
            }
            if (current.equals(cls) || Pilot.owners.containsKey(current) || !Pilot.platform(current))
                continue;
            var type = Class.forName(current, false, ClassLoader.getPlatformClassLoader());
            for (var m : type.getMethods()) {
                if (Modifier.isStatic(m.getModifiers())) continue;
                if (Pilot.signature(owner, m.getName(), org.objectweb.asm.Type.getMethodDescriptor(m))
                        .equals(sig)) return true;
            }
        }
        return false;
    }

    static record Traversal(LinkedHashMap<String, String> parents, Map<String, String> rootOf) {}

    // Multi-source BFS seeded with all roots in deterministic order.
    // Preserves the exact union of reachable methods and a shortest witness path per method.
    static Traversal multiSourceBfs(Map<String, ? extends Collection<String>> edges,
                                    Collection<String> roots) {
        var parents = new LinkedHashMap<String, String>();
        var rootOf = new HashMap<String, String>();
        var queue = new ArrayDeque<String>();
        for (String root : roots) {
            if (parents.containsKey(root)) continue;
            parents.put(root, null);
            rootOf.put(root, root);
            queue.add(root);
        }
        while (!queue.isEmpty()) {
            String current = queue.remove();
            var nexts = edges.get(current);
            if (nexts == null) continue;
            String root = rootOf.get(current);
            for (String next : nexts) {
                if (!parents.containsKey(next)) {
                    parents.put(next, current);
                    rootOf.put(next, root);
                    queue.add(next);
                }
            }
        }
        return new Traversal(parents, rootOf);
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        long start = System.nanoTime();
        Path profile = dir.resolve("graph-profile.tsv");
        mark(profile, start, "discovery", null);
        Pilot.main(new String[]{args[0], "discover"});
        mark(profile, start, "roots", null);
        var supertypes = loadSupertypes(dir.resolve("owners.tsv"));
        var classDigests = loadClassDigests(dir.resolve("owners.tsv"));
        List<String> paths = new ArrayList<>();
        for (String line : Files.readAllLines(dir.resolve("analysis-locations.tsv")))
            paths.add(line.split("\t")[1]);
        String main = null;
        try (var jar = new JarFile(args[2])) {
            if (jar.getManifest() != null)
                main = jar.getManifest().getMainAttributes().getValue("Main-Class");
        }
        String policy = args.length > 3 ? args[3] : "cli";
        var roots = selectRoots(dir, args[1], policy, main, Path.of(paths.get(0)));
        mark(profile, start, "view", null);
        var view = new ProfiledView(new JavaClassPathAnalysisInputLocation(
                String.join(File.pathSeparator, paths), SourceType.Application));
        var ids = view.getIdentifierFactory();
        mark(profile, start, "cha", view);
        Timer timer = new Timer("class-profile", true);
        timer.schedule(new TimerTask() {
            public void run() {
                try { mark(profile, start, "sample", view); }
                catch (java.io.IOException ex) { cancel(); }
            }
        }, 5000, 5000);
        var cha = new ClassHierarchyAnalysisAlgorithm(view);
        var graph = cha.initialize(roots.stream().map(ids::parseMethodSignature).toList());
        timer.cancel();
        mark(profile, start, "edges", view);
        var edges = new TreeMap<String, Set<String>>();
        var canonical = new HashMap<String, String>();
        var pending = new LinkedHashSet<MethodSignature>();
        var expanded = new HashSet<String>();
        while (true) {
            for (var m : graph.getMethodSignatures()) {
                String src = m.toString();
                if (!expanded.add(src)) continue;
                var targets = edges.computeIfAbsent(src, k -> new TreeSet<>());
                for (var t : graph.callTargetsFrom(m)) {
                    String raw = t.toString();
                    String dest = canonical.get(raw);
                    if (dest == null) {
                        String cls = raw.substring(1, raw.indexOf(':'));
                        var clsOwners = Pilot.owners.getOrDefault(cls, Set.of());
                        if (clsOwners.size() == 1) {
                            var resolvedSig = resolveClasspathMethod(view, t);
                            if (resolvedSig.isPresent()) {
                                MethodSignature targetSig = resolvedSig.get();
                                dest = targetSig.toString();
                                if (!dest.equals(raw) && !expanded.contains(dest)
                                        && view.getMethod(targetSig).map(JavaSootMethod::isConcrete).orElse(false))
                                    pending.add(targetSig);
                            } else {
                                dest = raw;
                            }
                        } else {
                            dest = raw;
                        }
                        canonical.put(raw, dest);
                    }
                    targets.add(dest);
                }
            }
            pending.removeIf(s -> expanded.contains(s.toString()));
            if (pending.isEmpty()) break;
            var batch = new ArrayList<>(pending);
            pending.clear();
            graph = cha.initialize(batch);
        }
        mark(profile, start, "traversal", view);
        for (String root : roots) {
            if (!edges.containsKey(root)) throw new IllegalStateException("Missing CHA root " + root);
        }
        var traversal = multiSourceBfs(edges, roots);
        var parents = traversal.parents();
        var rootOf = traversal.rootOf();
        long rows = parents.size(), uniqueEdges = 0;
        if (rows > MAX_ROWS) throw new IllegalStateException("Reachability row limit exceeded: " + MAX_ROWS);
        var resolved = new HashMap<String,String>();
        try (var out = Files.newBufferedWriter(dir.resolve("reachable.tsv"))) {
            for (String sig : parents.keySet()) {
                String cls = sig.substring(1, sig.indexOf(':'));
                var owners = Pilot.owners.getOrDefault(cls, Set.of());
                String owner;
                if (owners.size() > 1) {
                    var digests = classDigests.getOrDefault(cls, Set.of());
                    owner = digests.size() == 1 ? "IDENTICAL" : "AMBIGUOUS";
                }
                else if (owners.isEmpty()) owner = Pilot.platform(cls) ? "PLATFORM" : "UNKNOWN";
                else if (view.getMethod(ids.parseMethodSignature(sig)).isPresent())
                    owner = owners.iterator().next();
                else owner = inheritedPlatformMethod(cls, sig, supertypes) ? "INHERITED_PLATFORM" : "MISSING";
                resolved.put(sig, owner);
                uniqueEdges += edges.getOrDefault(sig, Set.of()).size();
                out.write(String.join("\t", rootOf.get(sig), owner, sig, Objects.toString(parents.get(sig), "")));
                out.newLine();
            }
        }
        Files.writeString(dir.resolve("counts.tsv"), roots.size() + "\t" + resolved.size()
                + "\t" + uniqueEdges + "\t" + rows);
        mark(profile, start, "done", view);
    }
}
