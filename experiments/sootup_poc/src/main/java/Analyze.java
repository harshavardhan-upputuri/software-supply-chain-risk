import java.util.*;
import sootup.callgraph.*;
import sootup.core.model.SourceType;
import sootup.core.signatures.MethodSignature;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.views.JavaView;

public class Analyze {
    static List<MethodSignature> path(CallGraph graph, MethodSignature root, MethodSignature goal) {
        var queue = new ArrayDeque<MethodSignature>();
        var parent = new HashMap<MethodSignature, MethodSignature>();
        queue.add(root);
        parent.put(root, null);
        while (!queue.isEmpty()) {
            var current = queue.remove();
            if (current.equals(goal)) {
                var result = new LinkedList<MethodSignature>();
                for (var m = current; m != null; m = parent.get(m)) result.addFirst(m);
                return result;
            }
            for (var next : graph.callTargetsFrom(current)) {
                if (!parent.containsKey(next)) {
                    parent.put(next, current);
                    queue.add(next);
                }
            }
        }
        return List.of();
    }

    static boolean check(String jar, boolean positive) {
        String app = positive ? "demo.Reachable" : "demo.Unreachable";
        long start = System.nanoTime();
        try {
            var view = new JavaView(List.of(
                new JavaClassPathAnalysisInputLocation("target/test-classes", SourceType.Application),
                new JavaClassPathAnalysisInputLocation(jar, SourceType.Library)));
            var ids = view.getIdentifierFactory();
            var root = ids.parseMethodSignature("<" + app + ": void main(java.lang.String[])>");
            var helper = ids.parseMethodSignature("<" + app + ": java.lang.String "
                    + (positive ? "normalize" : "identity") + "(java.lang.String)>");
            var sink = ids.parseMethodSignature(
                "<org.apache.commons.io.FilenameUtils: java.lang.String normalize(java.lang.String)>");
            for (var m : List.of(root, helper, sink))
                view.getMethod(m).orElseThrow(() -> new IllegalStateException("Missing " + m)).getBody();
            var graph = new ClassHierarchyAnalysisAlgorithm(view).initialize(List.of(root));
            var control = path(graph, root, helper);
            var found = path(graph, root, sink);
            boolean pass = control.equals(List.of(root, helper)) &&
                (positive ? found.equals(List.of(root, helper, sink)) : found.isEmpty());
            System.out.printf(Locale.ROOT, "%s %s %.2f ms edges=%d control=%s sinkPath=%s%n",
                pass ? "PASS" : "FAIL", found.isEmpty() ? "UNVERIFIED" : "REACHABLE",
                (System.nanoTime() - start) / 1e6, graph.callCount(), control, found);
            return pass;
        } catch (RuntimeException | LinkageError e) {
            System.err.println("FAIL UNVERIFIED " + app);
            e.printStackTrace();
            return false;
        }
    }

    public static void main(String[] args) {
        if (!(check(args[0], true) & check(args[0], false))) System.exit(1);
    }
}
