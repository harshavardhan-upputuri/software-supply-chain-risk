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
    static void row(String... fields) {
        if (++emitted > 300000) throw new IllegalArgumentException("edge budget");
        for (var field : fields)
            if (field.chars().anyMatch(Character::isISOControl))
                throw new IllegalArgumentException("invalid name");
        System.out.println(String.join("\t", fields));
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
        var cp = new ArrayList<Path>();
        long bytes = 0;
        for (String line : Files.readAllLines(Path.of("jars.txt"))) {
            var path = Path.of(line);
            // Use only class entries. Discard manifest class paths and compiler plug-ins.
            var clean = Path.of("dep" + cp.size() + ".jar");
            try (var jar = new JarFile(path.toFile(), false);
                 var out = new JarOutputStream(Files.newOutputStream(clean))) {
                if (jar.isMultiRelease()) throw new IOException("multi-release JAR");
                for (var entries = jar.entries(); entries.hasMoreElements();) {
                    var entry = entries.nextElement();
                    var name = entry.getName();
                    if (!name.endsWith(".class") || name.startsWith("META-INF/") ||
                        name.endsWith("module-info.class") || name.endsWith("package-info.class")) continue;
                    if (!name.matches("[A-Za-z0-9_$/]+\\.class")) throw new IOException("class name");
                    byte[] data;
                    try (var in = jar.getInputStream(entry)) { data = in.readNBytes(4194305); }
                    bytes += data.length;
                    if (data.length > 4194304 || bytes > 134217728) throw new IOException("class budget");
                    inspect(data, Integer.toString(cp.size()), name.substring(0, name.length()-6));
                    out.putNextEntry(new JarEntry(name));
                    out.write(data);
                    out.closeEntry();
                }
            }
            cp.add(clean);
        }
        var compiler = ToolProvider.getSystemJavaCompiler();
        var output = Files.createDirectory(Path.of("out"));
        try (var fm = compiler.getStandardFileManager(null, Locale.ROOT, java.nio.charset.StandardCharsets.UTF_8);
             var files = Files.walk(Path.of("src"))) {
            fm.setLocationFromPaths(StandardLocation.CLASS_PATH, cp);
            fm.setLocationFromPaths(StandardLocation.SOURCE_PATH, List.of());
            fm.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(output));
            var sources = fm.getJavaFileObjectsFromPaths(files.filter(p -> p.toString().endsWith(".java")).toList());
            if (!compiler.getTask(null, fm, null, List.of("-proc:none", "-implicit:none", "-g:none"),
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
