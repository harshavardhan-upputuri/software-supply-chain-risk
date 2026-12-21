import java.util.*;
import sootup.callgraph.ClassHierarchyAnalysisAlgorithm;
import sootup.core.model.SourceType;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.views.JavaView;

public class RealProject {
    public static void main(String[] args) {
        long start = System.nanoTime();
        System.out.println("JDK " + Runtime.version());
        var view = new JavaView(new JavaClassPathAnalysisInputLocation(args[0], SourceType.Application));
        var ids = view.getIdentifierFactory();
        String prefix = "<org.apache.commons.compress.archivers.sevenz.";
        var root = ids.parseMethodSignature(prefix + "CLI: void main(java.lang.String[])>");
        var sink = ids.parseMethodSignature(prefix + "Folder: java.lang.Iterable getOrderedCoders()>");
        for (var method : List.of(root, sink)) view.getMethod(method).orElseThrow().getBody();
        long beforeGraph = System.nanoTime();
        var graph = new ClassHierarchyAnalysisAlgorithm(view).initialize(List.of(root));
        long afterGraph = System.nanoTime();
        var paths = new ArrayList<List<sootup.core.signatures.MethodSignature>>();
        if (graph.containsMethod(sink)) {
            for (var caller : graph.callSourcesTo(sink)) {
                var path = Analyze.path(graph, root, caller);
                if (!path.isEmpty() && !path.contains(sink)) {
                    path.add(sink);
                    paths.add(path);
                }
            }
        }
        long end = System.nanoTime();
        System.out.printf(Locale.ROOT, "analysis_ms=%.2f graph_ms=%.2f nodes=%d calls=%d%n",
            (end-start)/1e6, (afterGraph-beforeGraph)/1e6,
            graph.getMethodSignatures().size(), graph.callCount());
        if (paths.isEmpty()) {
            System.out.println("UNVERIFIED");
            System.exit(2);
        }
        System.out.println("REACHABLE");
        for (var path : paths) {
            System.out.println("Path:");
            path.forEach(System.out::println);
        }
    }
}
