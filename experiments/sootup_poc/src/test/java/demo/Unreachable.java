package demo;

public class Unreachable {
    public static void main(String[] args) {
        identity(args[0]);
    }

    static String identity(String name) {
        return name;
    }
}
