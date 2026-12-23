// Prints what Ghidra's Java emulator computes for p-code operations Ghidra's
// C++ can't: values wider than 8 bytes (SSE and AVX registers), and half,
// x87 extended and quad floats. It calls BytesPcodeArithmetic, the
// arithmetic PcodeEmulator itself runs, with Ghidra's own jars. repX's Rust
// port (crates/repx-core/src/pemu/wide.rs, bigfloat.rs, float.rs) must agree
// on every row. Built and run by tools/make_pemu_fixtures.sh; a development
// tool, not part of repX.
//
// Output: as opbehavior_dump.cc, with each value printed as the hex number
// its little-endian bytes hold, and "e" when Ghidra throws.
//     @ INT_ADD 16 16 16
//     ffffffffffffffffffffffffffffffff 1 0
import ghidra.pcode.exec.BytesPcodeArithmetic;
import ghidra.program.model.pcode.PcodeOp;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

public class OpBehaviorDump {
	static long seed = 0x9e3779b97f4a7c15L;

	static long rnd() {
		seed ^= seed << 13;
		seed ^= seed >>> 7;
		seed ^= seed << 17;
		return seed * 0x2545f4914f6cdd1dL;
	}

	static final BytesPcodeArithmetic A = BytesPcodeArithmetic.LITTLE_ENDIAN;
	static final StringBuilder out = new StringBuilder();

	static BigInteger mask(int size) {
		return BigInteger.ONE.shiftLeft(8 * size).subtract(BigInteger.ONE);
	}

	static byte[] bytes(BigInteger v, int size) {
		byte[] b = new byte[size];
		for (int i = 0; i < size; i++) {
			b[i] = v.shiftRight(8 * i).byteValue();
		}
		return b;
	}

	static String hex(byte[] b) {
		BigInteger v = BigInteger.ZERO;
		for (int i = b.length - 1; i >= 0; i--) {
			v = v.shiftLeft(8).or(BigInteger.valueOf(b[i] & 0xff));
		}
		return v.toString(16);
	}

	static void header(int op, int... sizes) {
		out.append("@ ").append(PcodeOp.getMnemonic(op));
		for (int s : sizes) {
			out.append(' ').append(s);
		}
		out.append('\n');
	}

	static void unrow(int op, int so, int si, BigInteger a) {
		byte[] x = bytes(a, si);
		out.append(hex(x)).append(' ');
		try {
			out.append(hex(A.unaryOp(op, so, si, x)));
		}
		catch (Throwable t) {
			out.append('e');
		}
		out.append('\n');
	}

	static void binrow(int op, int so, int s1, int s2, BigInteger a, BigInteger b) {
		byte[] x = bytes(a, s1), y = bytes(b, s2);
		out.append(hex(x)).append(' ').append(hex(y)).append(' ');
		try {
			out.append(hex(A.binaryOp(op, so, s1, x, s2, y)));
		}
		catch (Throwable t) {
			out.append('e');
		}
		out.append('\n');
	}

	static void unary(int op, int so, int si, List<BigInteger> v) {
		header(op, so, si);
		for (BigInteger a : v) {
			unrow(op, so, si, a);
		}
	}

	static void binary(int op, int so, int s1, int s2, List<BigInteger> v, List<BigInteger> w,
			int randoms) {
		header(op, so, s1, s2);
		for (BigInteger a : v) {
			for (BigInteger b : w) {
				binrow(op, so, s1, s2, a, b);
			}
		}
		for (int i = 0; i < randoms; i++) {
			binrow(op, so, s1, s2, v.get((int) Long.remainderUnsigned(rnd(), v.size())),
				w.get((int) Long.remainderUnsigned(rnd(), w.size())));
		}
	}

	static BigInteger randomBits(int size) {
		BigInteger v = BigInteger.ZERO;
		for (int i = 0; i < size; i += 8) {
			v = v.shiftLeft(64).or(new BigInteger(Long.toUnsignedString(rnd())));
		}
		v = v.and(mask(size));
		return v.shiftRight((int) Long.remainderUnsigned(rnd(), 8 * size));
	}

	static List<BigInteger> ints(int size, int randoms) {
		List<BigInteger> v = new ArrayList<>();
		BigInteger m = mask(size);
		BigInteger[] edge = { BigInteger.ZERO, BigInteger.ONE, BigInteger.TWO, BigInteger.valueOf(7),
			BigInteger.valueOf(0x80), BigInteger.ONE.shiftLeft(63), BigInteger.ONE.shiftLeft(64),
			mask(8), BigInteger.ONE.shiftLeft(8 * size - 1),
			BigInteger.ONE.shiftLeft(8 * size - 1).subtract(BigInteger.ONE), m,
			m.subtract(BigInteger.ONE), new BigInteger("123456789abcdef0fedcba9876543210", 16) };
		for (BigInteger e : edge) {
			BigInteger x = e.and(m);
			if (!v.contains(x)) {
				v.add(x);
			}
		}
		for (int i = 0; i < randoms; i++) {
			v.add(randomBits(size));
		}
		return v;
	}

	static List<BigInteger> list(String... hex) {
		List<BigInteger> v = new ArrayList<>();
		for (String h : hex) {
			v.add(new BigInteger(h, 16));
		}
		return v;
	}

	static final String[] HALF = { "0", "8000", "3c00", "bc00", "3800", "3e00", "4100", "c100",
		"4200", "3555", "1", "3ff", "83ff", "400", "7bff", "fbff", "7c00", "fc00", "7e00", "fe00",
		"7c01", "7e55", "5bff", "4bff", "6800", "3bff" };
	static final String[] X87 = { "0", "80000000000000000000", "3fff8000000000000000",
		"bfff8000000000000000", "3ffe8000000000000000", "3fffc000000000000000",
		"4000a000000000000000", "c000a000000000000000", "4000c000000000000000",
		"3ffdaaaaaaaaaaaaaaab", "00018000000000000000", "1", "8000000000000001",
		"00008000000000000000", "3fff4000000000000000", "7ffeffffffffffffffff",
		"fffeffffffffffffffff", "7fff8000000000000000", "ffff8000000000000000",
		"7fff0000000000000000", "7fffc000000000000000", "ffffc000000000000000",
		"7fff8000000000000001", "403e8000000000000000", "c03e8000000000000000",
		"403f8000000000000000", "3ffdffffffffffffffff", "401e8000000000000000" };
	static final String[] QUAD = { "0", "80000000000000000000000000000000",
		"3fff0000000000000000000000000000", "bfff0000000000000000000000000000",
		"3ffe0000000000000000000000000000", "3fff8000000000000000000000000000",
		"40004000000000000000000000000000", "c0004000000000000000000000000000",
		"40008000000000000000000000000000", "3ffd5555555555555555555555555555",
		"00010000000000000000000000000000", "1", "8000ffffffffffffffffffffffffffff",
		"7ffeffffffffffffffffffffffffffff", "fffeffffffffffffffffffffffffffff",
		"7fff0000000000000000000000000000", "ffff0000000000000000000000000000",
		"7fff8000000000000000000000000000", "ffff8000000000000000000000000000",
		"7fff0000000000000000000000000001", "403e0000000000000000000000000000",
		"c03e0000000000000000000000000000", "403f0000000000000000000000000000",
		"407e0000000000000000000000000000", "3ffdffffffffffffffffffffffffffff",
		"3fff0000000000000000000000000001" };

	/** Random floats of a format: random encodings, and numbers near 1. */
	static List<BigInteger> floats(int size, String[] edge, int randoms) {
		List<BigInteger> v = list(edge);
		int expPos = size == 2 ? 10 : size == 10 ? 64 : 112;
		int expBits = size == 2 ? 5 : 15;
		int bias = (1 << (expBits - 1)) - 1;
		for (int i = 0; i < randoms; i++) {
			BigInteger r = randomBits(size).or(randomBits(size).shiftLeft(8 * size / 2)).and(mask(size));
			if ((rnd() & 1) == 0) {
				int spread = size == 2 ? 12 : 120;
				long e = bias - spread / 2 + Long.remainderUnsigned(rnd(), spread);
				BigInteger frac = r.and(BigInteger.ONE.shiftLeft(expPos).subtract(BigInteger.ONE));
				if (size == 10) {
					frac = frac.setBit(63);
				}
				r = frac.or(BigInteger.valueOf(e).shiftLeft(expPos));
				if ((rnd() & 1) == 0) {
					r = r.setBit(8 * size - 1);
				}
			}
			v.add(r);
		}
		return v;
	}

	static final String[] SINGLE = { "0", "80000000", "3f800000", "bf800000", "3fc00000", "7f7fffff",
		"1", "7f800000", "7fc00000", "ffc00000", "4f000000", "5f800000", "3eaaaaab" };
	static final String[] DOUBLE = { "0", "8000000000000000", "3ff0000000000000",
		"bff0000000000000", "3ff8000000000000", "7fefffffffffffff", "1", "7ff0000000000000",
		"7ff8000000000000", "fff8000000000000", "43e0000000000000", "43f0000000000000",
		"3fd5555555555555", "36a0000000000000", "c7efffffe0000000" };

	static void floatOps(int size, List<BigInteger> f, List<BigInteger> g) {
		int[] cmp = { PcodeOp.FLOAT_EQUAL, PcodeOp.FLOAT_NOTEQUAL, PcodeOp.FLOAT_LESS,
			PcodeOp.FLOAT_LESSEQUAL };
		for (int op : cmp) {
			binary(op, 1, size, size, f, f, 64);
		}
		int[] ar = { PcodeOp.FLOAT_ADD, PcodeOp.FLOAT_SUB, PcodeOp.FLOAT_MULT, PcodeOp.FLOAT_DIV };
		for (int op : ar) {
			binary(op, size, size, size, f, f, 256);
		}
		unary(PcodeOp.FLOAT_NAN, 1, size, g);
		int[] un = { PcodeOp.FLOAT_NEG, PcodeOp.FLOAT_ABS, PcodeOp.FLOAT_SQRT, PcodeOp.FLOAT_CEIL,
			PcodeOp.FLOAT_FLOOR, PcodeOp.FLOAT_ROUND };
		for (int op : un) {
			unary(op, size, size, g);
		}
	}

	public static void main(String[] args) {
		out.append("# Ghidra 12.0.3 BytesPcodeArithmetic (Java, ")
				.append(System.getProperty("os.arch"))
				.append("): tools/ghidra_oracle/OpBehaviorDump.java\n");
		// Wide integers.
		int[] cmp = { PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL, PcodeOp.INT_SLESS,
			PcodeOp.INT_SLESSEQUAL, PcodeOp.INT_LESS, PcodeOp.INT_LESSEQUAL, PcodeOp.INT_CARRY,
			PcodeOp.INT_SCARRY, PcodeOp.INT_SBORROW };
		int[] ar = { PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_XOR, PcodeOp.INT_AND,
			PcodeOp.INT_OR, PcodeOp.INT_MULT, PcodeOp.INT_DIV, PcodeOp.INT_SDIV, PcodeOp.INT_REM,
			PcodeOp.INT_SREM };
		for (int s : new int[] { 10, 16, 32 }) {
			List<BigInteger> v = ints(s, 4);
			for (int op : cmp) {
				binary(op, 1, s, s, v, v, 32);
			}
			for (int op : ar) {
				binary(op, s, s, s, v, v, 32);
			}
			List<BigInteger> u = ints(s, 24);
			int[] un = { PcodeOp.COPY, PcodeOp.INT_2COMP, PcodeOp.INT_NEGATE };
			for (int op : un) {
				unary(op, s, s, u);
			}
			unary(PcodeOp.POPCOUNT, 1, s, u);
			unary(PcodeOp.LZCOUNT, 4, s, u);
			unary(PcodeOp.LZCOUNT, 1, s, u);
			List<BigInteger> amounts = list("0", "1", "7", "8", "3f", "40", "41", "4f", "50", "7f",
				"80", "81", "ff", "100", "1ff", "200", "ffffffff", "100000000");
			for (int op : new int[] { PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT, PcodeOp.INT_SRIGHT }) {
				binary(op, s, s, s, v, amounts, 0);
				binary(op, s, s, 4, v, amounts.subList(0, 16), 0);
			}
			for (int t : new int[] { 1, 4, 8 }) {
				unary(PcodeOp.INT_ZEXT, s, t, ints(t, 8));
				unary(PcodeOp.INT_SEXT, s, t, ints(t, 8));
			}
		}
		unary(PcodeOp.INT_ZEXT, 32, 16, ints(16, 8));
		unary(PcodeOp.INT_SEXT, 32, 16, ints(16, 8));
		// PIECE of equal halves (Java shifts by the first input's size).
		binary(PcodeOp.PIECE, 16, 8, 8, ints(8, 4), ints(8, 4), 16);
		binary(PcodeOp.PIECE, 32, 16, 16, ints(16, 4), ints(16, 4), 16);
		int[][] subs = { { 8, 16 }, { 4, 16 }, { 1, 16 }, { 16, 32 }, { 8, 32 }, { 8, 10 },
			{ 2, 10 } };
		List<BigInteger> offsets = list("0", "1", "2", "4", "8", "c", "f", "10", "11", "18", "20");
		for (int[] p : subs) {
			binary(PcodeOp.SUBPIECE, p[0], p[1], 4, ints(p[1], 8), offsets, 0);
		}
		// Half precision: Java's long path.
		List<BigInteger> h = floats(2, HALF, 40), hu = floats(2, HALF, 200);
		floatOps(2, h, hu);
		// x87 extended and quad: BigFloat.
		List<BigInteger> x = floats(10, X87, 20), xu = floats(10, X87, 150);
		floatOps(10, x, xu);
		List<BigInteger> q = floats(16, QUAD, 20), qu = floats(16, QUAD, 150);
		floatOps(16, q, qu);
		// Conversions with a wide or half side.
		List<BigInteger> single = list(SINGLE), dbl = list(DOUBLE);
		Object[][] f2f = { { 4, 2, hu }, { 8, 2, hu }, { 2, 4, single }, { 2, 8, dbl },
			{ 8, 10, xu }, { 4, 10, xu }, { 16, 10, xu }, { 10, 8, dbl }, { 10, 4, single },
			{ 8, 16, qu }, { 4, 16, qu }, { 10, 16, qu }, { 16, 8, dbl }, { 16, 4, single } };
		for (Object[] c : f2f) {
			@SuppressWarnings("unchecked")
			List<BigInteger> in = (List<BigInteger>) c[2];
			unary(PcodeOp.FLOAT_FLOAT2FLOAT, (Integer) c[0], (Integer) c[1], in);
		}
		for (int t : new int[] { 1, 2, 4, 8 }) {
			unary(PcodeOp.FLOAT_TRUNC, t, 2, hu);
			unary(PcodeOp.FLOAT_INT2FLOAT, 2, t, ints(t, 24));
		}
		for (int t : new int[] { 1, 4, 8, 16 }) {
			unary(PcodeOp.FLOAT_TRUNC, t, 10, xu);
			unary(PcodeOp.FLOAT_TRUNC, t, 16, qu);
			unary(PcodeOp.FLOAT_INT2FLOAT, 10, t, ints(t, 24));
			unary(PcodeOp.FLOAT_INT2FLOAT, 16, t, ints(t, 24));
		}
		unary(PcodeOp.FLOAT_TRUNC, 16, 8, dbl);
		unary(PcodeOp.FLOAT_INT2FLOAT, 8, 16, ints(16, 24));
		unary(PcodeOp.FLOAT_INT2FLOAT, 4, 16, ints(16, 24));
		// Sizes Ghidra has no float format for.
		unary(PcodeOp.FLOAT_NEG, 12, 12, list("0"));
		unary(PcodeOp.FLOAT_NEG, 3, 3, list("0"));
		System.out.print(out);
	}
}
