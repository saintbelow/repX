// A Java class with one of each structure repX reads: constants of every
// kind, fields, an interface, an inner class, exceptions, both switch
// instructions and a lambda (invokedynamic with a bootstrap method).
import java.util.function.IntUnaryOperator;

public class Hello implements Runnable {
    public static final int ANSWER = 42;
    static final long BIG = 1L << 40;
    static final double HALF = 0.5;
    private String name = "repX";

    interface Greeter { String greet(String who); }

    static class Inner implements Greeter {
        public String greet(String who) { return "hello, " + who; }
    }

    public void run() { System.out.println(new Inner().greet(name)); }

    static int pick(int n) {
        switch (n) {
            case 0: return 10;
            case 1: return 11;
            case 2: return 12;
            default: break;
        }
        switch (n) {
            case 100: return 1;
            case 10000: return 2;
            default: return -1;
        }
    }

    static int safeDivide(int a, int b) throws IllegalStateException {
        try {
            return a / b;
        } catch (ArithmeticException e) {
            throw new IllegalStateException("no", e);
        }
    }

    public static void main(String[] args) {
        IntUnaryOperator twice = x -> x * 2;
        new Hello().run();
        System.out.println(twice.applyAsInt(pick(args.length)) + safeDivide(BIG > 0 ? 6 : 1, 3) + HALF);
    }
}
