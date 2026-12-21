package demo;

import org.apache.commons.io.FilenameUtils;

public class Reachable {
    public static void main(String[] args) {
        normalize(args[0]);
    }

    static String normalize(String name) {
        return FilenameUtils.normalize(name);
    }
}
