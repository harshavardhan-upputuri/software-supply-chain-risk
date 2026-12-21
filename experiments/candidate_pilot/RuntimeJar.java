import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import java.util.zip.ZipFile;

/** Materialize the running JDK's effective class entries for ASM and SootUp. */
public class RuntimeJar {
    public static void main(String[] args) throws IOException {
        for (String pair : Files.readAllLines(Path.of(args[0]))) {
            String[] paths = pair.split("\\t");
            try (var input = new JarFile(new File(paths[0]), true, ZipFile.OPEN_READ,
                                         JarFile.runtimeVersion());
                 var output = new JarOutputStream(Files.newOutputStream(Path.of(paths[1]),
                                                    StandardOpenOption.CREATE_NEW))) {
                Set<String> seen = new HashSet<>();
                for (var entry : Collections.list(input.entries())) {
                    if (!seen.add(entry.getName())) throw new IOException("Duplicate entry " + entry);
                }
                for (var entry : input.versionedStream().toList()) {
                    String name = entry.getName();
                    if (!name.endsWith(".class") || name.startsWith("META-INF/")) continue;
                    if (!input.getJarEntry(name).getRealName().equals(entry.getRealName()))
                        throw new IOException("Ambiguous runtime entry " + name);
                    var target = new JarEntry(name);
                    target.setTime(0);
                    output.putNextEntry(target);
                    try (var stream = input.getInputStream(entry)) {
                        stream.transferTo(output);
                    }
                    output.closeEntry();
                }
            }
        }
    }
}
