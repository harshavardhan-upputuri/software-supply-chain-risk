import java.io.*;
import java.lang.classfile.*;
import java.lang.classfile.instruction.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import javax.tools.*;

/** JDK 24+. Read models only. Never load application classes or run annotation processors. */
class DependencyEdges {
    static final ClassFile reader = ClassFile.of();
    static int emitted;
    static BufferedWriter indexWriter;
    static void row(String... fields) {
        if (++emitted > (indexWriter == null ? 300000 : 12_000_000))
            throw new IllegalArgumentException("edge budget");
        for (var field : fields)
            for (int i = 0; i < field.length(); i++)
                if (Character.isISOControl(field.charAt(i)))
                    throw new IllegalArgumentException("invalid name");
        String record = String.join("\t", fields);
        if (indexWriter == null) System.out.println(record);
        else try {
            indexWriter.write(record);
            indexWriter.write('\n');
        } catch (IOException e) { throw new UncheckedIOException(e); }
    }

    static void inspect(byte[] data, String origin, String expected) {
        var model = reader.parse(data);
        var owner = model.thisClass().asInternalName();
        if (!owner.equals(expected)) throw new IllegalArgumentException("class identity mismatch");
        row("C", owner, origin, model.superclass().map(c -> c.asInternalName()).orElse(""),
            String.join(",", model.interfaces().stream().map(c -> c.asInternalName()).toList()),
            Integer.toString(model.flags().flagsMask()));
        for (var method : model.methods()) {
            var id = owner + "#" + method.methodName().stringValue() + method.methodType().stringValue();
            row("M", id, Integer.toString(method.flags().flagsMask()));
            if (method.code().isEmpty()) continue;
            for (var element : method.code().get()) {
                if (element instanceof InvokeInstruction call) {
                    row("E", id, call.opcode().name(), call.owner().asInternalName() + "#"
                        + call.name().stringValue() + call.type().stringValue());
                } else if (element instanceof InvokeDynamicInstruction) {
                    row("D", id);
                }
            }
        }
    }

    public static void main(String[] args) throws Exception {
        int feature = args.length == 0 ? Runtime.version().feature() : Integer.parseInt(args[0]);
        if (feature < 8 || feature > Runtime.version().feature())
            throw new IOException("Unsupported target runtime " + feature);
        var target = Runtime.Version.parse(Integer.toString(feature));
        boolean indexing = args.length == 2 && args[1].equals("--index");
        var cp = new ArrayList<Path>();
        var scopes = Files.readAllLines(Path.of("scopes.txt"));
        int index = -1;
        long bytes = 0;
        for (String line : Files.readAllLines(Path.of("jars.txt"))) {
            var path = Path.of(line);
            // Use only class entries. Discard manifest class paths and compiler plug-ins.
            String scope = scopes.get(++index);
            if (indexing && Files.isDirectory(path)) {
                try (var writer = Files.newBufferedWriter(Path.of(index + ".rows"));
                     var files = Files.walk(path)) {
                    indexWriter = writer;
                    for (var file : files.filter(f -> f.toString().endsWith(".class")).sorted().toList()) {
                        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                                || Files.size(file) > 4194304) throw new IOException("invalid class file");
                        String name = path.relativize(file).toString().replace(File.separatorChar, '/');
                        if (name.endsWith("module-info.class") || name.endsWith("package-info.class")) continue;
                        byte[] data = Files.readAllBytes(file);
                        bytes += data.length;
                        if (bytes > 1073741824L) throw new IOException("class budget");
                        inspect(data, Integer.toString(index), name.substring(0, name.length()-6));
                    }
                }
                indexWriter = null;
                continue;
            }
            var clean = Path.of("dep" + index + ".jar");
            try (var jar = new JarFile(path.toFile(), false, JarFile.OPEN_READ, target);
                 var out = indexing ? null : new JarOutputStream(Files.newOutputStream(clean));
                 var writer = indexing ? Files.newBufferedWriter(Path.of(index + ".rows")) : null) {
                indexWriter = writer;
                // versionedStream exposes logical names, including version-only classes.
                // Reject physically duplicated entries instead of relying on ZIP order.
                var seen = new HashSet<String>();
                for (var entries = jar.entries(); entries.hasMoreElements();) {
                    var physical = entries.nextElement().getName();
                    if (physical.endsWith(".class") && !seen.add(physical))
                        throw new IOException("duplicate class entry " + physical);
                }
                for (var entries = jar.versionedStream().iterator(); entries.hasNext();) {
                    var entry = entries.next();
                    var name = entry.getName();
                    if (!name.endsWith(".class") || name.startsWith("META-INF/") ||
                        name.endsWith("module-info.class") || name.endsWith("package-info.class")) continue;
                    if (name.startsWith("/") || name.contains("\\") || name.contains("..")
                            || name.substring(0, name.length()-6).contains(".")) throw new IOException("class name");
                    byte[] data;
                    try (var in = jar.getInputStream(entry)) { data = in.readNBytes(4194305); }
                    bytes += data.length;
                    if (data.length > 4194304 || bytes > (indexing ? 1073741824L : 134217728))
                        throw new IOException("class budget");
                    if (!scope.equals("provided"))
                        inspect(data, Integer.toString(index), name.substring(0, name.length()-6));
                    if (indexing) continue;
                    out.putNextEntry(new JarEntry(name));
                    out.write(data);
                    out.closeEntry();
                }
            }
            indexWriter = null;
            if (!scope.equals("runtime")) cp.add(clean);
        }
        if (indexing) { System.out.println("END"); return; }
        var compiler = ToolProvider.getSystemJavaCompiler();
        var output = Files.createDirectory(Path.of("out"));
        try (var fm = compiler.getStandardFileManager(null, Locale.ROOT, java.nio.charset.StandardCharsets.UTF_8);
             var files = Files.walk(Path.of("src"))) {
            fm.setLocationFromPaths(StandardLocation.CLASS_PATH, cp);
            fm.setLocationFromPaths(StandardLocation.SOURCE_PATH, List.of());
            fm.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(output));
            var sources = fm.getJavaFileObjectsFromPaths(files.filter(p -> p.toString().endsWith(".java")).toList());
            if (!compiler.getTask(null, fm, null, List.of("-proc:none", "-implicit:none", "-g:none",
                                  "--release", Integer.toString(feature)),
                                  null, sources).call()) throw new IOException("application compilation failed");
        }
        try (var files = Files.walk(output)) {
            for (var p : files.filter(f -> f.toString().endsWith(".class")).toList()) {
                var name = output.relativize(p).toString().replace(File.separatorChar, '/');
                inspect(Files.readAllBytes(p), "app", name.substring(0, name.length()-6));
            }
        }
        row("END");
    }
}
