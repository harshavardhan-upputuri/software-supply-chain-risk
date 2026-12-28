import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.ConcurrentSkipListSet;
import org.apache.maven.repository.internal.MavenRepositorySystemUtils;
import org.eclipse.aether.*;
import org.eclipse.aether.artifact.*;
import org.eclipse.aether.collection.CollectRequest;
import org.eclipse.aether.connector.basic.BasicRepositoryConnectorFactory;
import org.eclipse.aether.graph.DependencyNode;
import org.eclipse.aether.repository.*;
import org.eclipse.aether.resolution.*;
import org.eclipse.aether.spi.connector.RepositoryConnectorFactory;
import org.eclipse.aether.spi.connector.transport.TransporterFactory;
import org.eclipse.aether.transport.http.HttpTransporterFactory;
import org.eclipse.aether.util.repository.SimpleArtifactDescriptorPolicy;

/** Resolve published models via Maven 3.9's bundled Resolver. No lifecycle or plugin execution. */
public class ResolveArtifacts {
    static void tree(DependencyNode parent, String indent, boolean optional,
                     List<String> lines, List<String> runtime) throws IOException {
        var children = parent.getChildren();
        for (int i = 0; i < children.size(); i++) {
            var node = children.get(i);
            var dep = node.getDependency();
            var a = node.getArtifact();
            if (a.getFile() == null || !a.getFile().isFile())
                throw new IOException("Unresolved dependency " + a);
            String scope = dep.getScope();
            boolean last = i == children.size() - 1;
            boolean opt = optional || dep.isOptional();
            lines.add(indent + (last ? "\\- " : "+- ") + a + ":" + scope + (opt ? " (optional)" : ""));
            if (scope.equals("runtime") || scope.equals("compile")) {
                if (!a.getExtension().equals("pom")) {
                    if (!a.getExtension().equals("jar"))
                        throw new IOException("Unsupported runtime artifact " + a);
                    runtime.add(a.getFile().getAbsolutePath());
                }
            }
            tree(node, indent + (last ? "   " : "|  "), opt, lines, runtime);
        }
    }

    public static void main(String[] args) throws Exception {
        Path stage = Path.of(args[0]);
        String group = args[2], name = args[3], version = args[4];
        var locator = MavenRepositorySystemUtils.newServiceLocator();
        locator.addService(RepositoryConnectorFactory.class, BasicRepositoryConnectorFactory.class);
        locator.addService(TransporterFactory.class, HttpTransporterFactory.class);
        var system = Objects.requireNonNull(locator.getService(RepositorySystem.class), "Maven Resolver unavailable");
        var session = MavenRepositorySystemUtils.newSession();
        session.setSystemProperties(System.getProperties());
        session.setOffline(Boolean.parseBoolean(args[5]));
        session.setLocalRepositoryManager(system.newLocalRepositoryManager(session, new LocalRepository(args[1])));
        session.setIgnoreArtifactDescriptorRepositories(true);
        session.setChecksumPolicy(RepositoryPolicy.CHECKSUM_POLICY_FAIL);
        session.setArtifactDescriptorPolicy(new SimpleArtifactDescriptorPolicy(false, false));
        var central = new RemoteRepository.Builder("central", "default", "https://repo.maven.apache.org/maven2/").build();
        var repos = List.of(central);
        var inputs = new ConcurrentSkipListSet<String>();
        session.setRepositoryListener(new AbstractRepositoryListener() {
            public void artifactResolved(RepositoryEvent e) {
                if (e.getFile() != null && e.getException() == null)
                    inputs.add(e.getFile().getAbsolutePath());
            }
            public void artifactDownloaded(RepositoryEvent e) {
                if (e.getException() == null) System.out.println("Downloaded " + e.getArtifact());
            }
        });
        // A verified legacy application may exist only in the application cache.
        var local = new HashMap<Artifact, File>();
        var root = new DefaultArtifact(group, name, "jar", version);
        for (var a : List.of(new DefaultArtifact(group, name, "pom", version), root,
                             new DefaultArtifact(group, name, "sources", "jar", version))) {
            String suffix = a.getClassifier().isEmpty() ? "" : "-" + a.getClassifier();
            var file = stage.resolve(name + "-" + version + suffix + "." + a.getExtension());
            if (!Files.exists(file)) {
                var result = system.resolveArtifact(session, new ArtifactRequest(a, repos, null));
                Files.copy(result.getArtifact().getFile().toPath(), file);
            }
            local.put(a, file.toFile());
        }
        session.setWorkspaceReader(new WorkspaceReader() {
            final WorkspaceRepository workspace = new WorkspaceRepository();
            public WorkspaceRepository getRepository() { return workspace; }
            public File findArtifact(Artifact a) { return local.get(a.setFile(null)); }
            public List<String> findVersions(Artifact a) { return List.of(); }
        });
        var model = system.readArtifactDescriptor(session, new ArtifactDescriptorRequest(root, repos, null));
        if (!model.getRelocations().isEmpty()) throw new IOException("Relocated artifact: " + model.getArtifact());
        var request = new CollectRequest(model.getDependencies(), model.getManagedDependencies(), repos);
        request.setRootArtifact(root);
        var result = system.resolveDependencies(session, new DependencyRequest(request, null));
        var lines = new ArrayList<String>();
        var runtime = new ArrayList<String>();
        lines.add(root.toString());
        tree(result.getRoot(), "", false, lines, runtime);
        Files.write(stage.resolve("dependency-tree.txt"), lines);
        Files.writeString(stage.resolve("runtime.cp"), String.join(File.pathSeparator, runtime));
        Files.write(stage.resolve("resolved.txt"), inputs);
    }
}
