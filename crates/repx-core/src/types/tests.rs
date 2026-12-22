use super::*;

fn lib(target: &str, c: &str) -> Types {
    let mut t = Types::new(Target::named(target).unwrap());
    let d = t.declare(c);
    assert!(d.problems.is_empty(), "{:?}", d.problems);
    t
}

/// `(name, byte offset)` of each field of `struct name`.
fn offsets(t: &Types, name: &str) -> (Vec<(String, u64)>, u64, u64) {
    let Some(Type::Record(i)) = t.tag(name) else {
        panic!("no struct {name}")
    };
    let l = t.layout(i).unwrap();
    let f = t.records[i]
        .fields
        .iter()
        .zip(&l.fields)
        .map(|(f, p)| (f.name.clone().unwrap_or_default(), p.offset()))
        .collect();
    (f, l.size, l.align)
}

const CONN: &str =
    "struct conn { int fd; char name[13]; long long bytes; struct conn *next; double rate; };";

#[test]
fn layouts_follow_the_target() {
    let x64 = lib("x86_64-linux", CONN);
    let (f, size, align) = offsets(&x64, "conn");
    let at: Vec<u64> = f.iter().map(|f| f.1).collect();
    assert_eq!((at, size, align), (vec![0, 4, 24, 32, 40], 48, 8));

    // i386 System V aligns 8-byte members to 4.
    let x86 = x64.retarget(Target::named("i386-linux").unwrap());
    let (f, size, _) = offsets(&x86, "conn");
    let at: Vec<u64> = f.iter().map(|f| f.1).collect();
    assert_eq!((at, size), (vec![0, 4, 20, 28, 32], 40));

    // Microsoft's doesn't, and long stays 4 bytes on 64-bit Windows.
    let win = lib("i386-windows", CONN);
    assert_eq!(offsets(&win, "conn").0[2].1, 24);
    let w64 = lib("x86_64-windows", "struct l { long a; long b; };");
    assert_eq!(offsets(&w64, "l").1, 8);
}

#[test]
fn packing_alignment_and_flexible_arrays() {
    let t = lib(
        "x86_64-linux",
        "struct __attribute__((packed)) p { char c; int i; short s; };
         #pragma pack(push, 2)
         struct q { char c; int i; double d; };
         #pragma pack(pop)
         struct r { char c; int i __attribute__((aligned(16))); };
         struct f { int n; char data[]; };
         union u { char c[5]; int i; };",
    );
    assert_eq!(offsets(&t, "p").1, 7);
    assert_eq!(offsets(&t, "p").0[1].1, 1);
    let q = offsets(&t, "q");
    assert_eq!((q.0[1].1, q.0[2].1, q.1, q.2), (2, 6, 14, 2));
    let r = offsets(&t, "r");
    assert_eq!((r.0[1].1, r.1, r.2), (16, 32, 16));
    let f = offsets(&t, "f");
    assert_eq!((f.0[1].1, f.1), (4, 4));
    assert_eq!(offsets(&t, "u").1, 8);
}

#[test]
fn typedefs_enums_and_prototypes() {
    let t = lib(
        "aarch64-macos",
        "typedef unsigned int u32;
         typedef unsigned char u8;
         typedef struct { u32 len; u8 *data; } buf_t, *pbuf;
         enum color { RED, GREEN = 5, BLUE };
         enum big { HUGE = 0x100000000 };
         int send_buf(int fd, const buf_t *b, ...);
         typedef int (*handler)(void *ctx, int code);
         extern handler handlers[4];",
    );
    assert_eq!(t.constant("BLUE"), Some(6));
    assert_eq!(t.size_of(&t.tag("color").unwrap()), Some(4));
    assert_eq!(t.size_of(&t.tag("big").unwrap()), Some(8));
    let p = t.function("send_buf").unwrap();
    assert!(p.variadic);
    assert_eq!(t.name(&p.params[1].ty), "buf_t *");
    assert_eq!(
        t.declarator(t.variable("handlers").unwrap(), "handlers"),
        "handler handlers[4]"
    );
    assert_eq!(
        t.declarator(t.typedef("handler").unwrap(), "h"),
        "int (*h)(void *ctx, int code)"
    );
    assert_eq!(t.size_of(&Type::Typedef("pbuf".into())), Some(8));
}

#[test]
fn printing_reads_back_the_same() {
    let src = "#pragma pack(push, 1)
        struct hdr { unsigned short kind; unsigned int len; };
        #pragma pack(pop)
        typedef struct node { struct node *next; union { int i; float f; } v; struct hdr h; } node_t;
        typedef enum { OFF, ON = 3 } state;
        struct bits { unsigned a : 3, b : 5; int : 0; signed char c : 2; } __attribute__((aligned(8)));
        void (*signal_like(int sig, void (*fn)(int)))(int);
        extern const char *names[];";
    let t = lib("x86_64-linux", src);
    let c = t.to_c();
    let back = lib("x86_64-linux", &c);
    assert_eq!(back.to_c(), c, "{c}");
    for n in ["hdr", "node", "bits"] {
        assert_eq!(offsets(&back, n), offsets(&t, n), "{n}");
    }
    let f = t.function("signal_like").unwrap();
    assert_eq!(f.params.len(), 2);
    assert!(matches!(t.resolve(&f.ret), Type::Ptr(p) if matches!(**p, Type::Func(_))));
}

#[test]
fn the_preprocessor_handles_what_headers_use() {
    let t = lib(
        "x86_64-linux",
        "#ifndef GUARD
         #define GUARD
         #define NAME_LEN (4 * 8)
         #define u16 unsigned short
         #if defined(GUARD) && NAME_LEN > 16
         struct a { char name[NAME_LEN]; u16 port; };
         #else
         struct a { int wrong; };
         #endif
         #if 0
         this is not C at all {
         #elif 1
         struct b { int x; };
         #endif
         #endif",
    );
    let (f, size, _) = offsets(&t, "a");
    assert_eq!((f.len(), f[1].1, size), (2, 32, 34));
    assert!(t.tag("b").is_some());
}

#[test]
fn bad_declarations_are_skipped_and_reported() {
    let mut t = Types::default();
    let d = t.declare(
        "struct ok1 { int a; };
         struct bad { mystery_t x; };
         int f(void) { return 1; }
         #define WRAP(x) x
         WRAP(int) g;
         struct ok2 { char c[sizeof(struct ok1)]; };",
    );
    assert_eq!(d.problems.len(), 2, "{:?}", d.problems);
    assert!(d.problems[0].text.contains("mystery_t"));
    assert!(
        d.problems[1].text.contains("cc -E"),
        "{}",
        d.problems[1].text
    );
    assert_eq!(offsets(&t, "ok2").1, 4);
    assert!(t.function("f").is_some());
}

#[test]
fn members_at_offsets() {
    let t = lib(
        "x86_64-linux",
        "struct pt { int x, y; };
         struct shape { int kind; struct pt pts[4]; union { long r; char tag[8]; }; };",
    );
    let s = t.tag("shape").unwrap();
    let path = |o, n| -> Vec<Step> { t.members_at(&s, o, n).pop().unwrap().path };
    use Step::*;
    assert_eq!(path(0, 4), [Field("kind".into())]);
    assert_eq!(
        path(4 + 8 * 2 + 4, 4),
        [Field("pts".into()), Index(2), Field("y".into())]
    );
    assert_eq!(path(40, 8), [Field("r".into())]);
    assert_eq!(path(41, 1), [Field("tag".into()), Index(1)]);
    assert!(t.members_at(&s, 100, 4).is_empty());
}

#[test]
fn reading_a_type_for_a_variable_uses_only_what_exists() {
    let t = lib("x86_64-linux", "struct conn { int fd; };");
    assert_eq!(
        t.parse_type("struct conn *").map(|ty| t.name(&ty)),
        Ok("struct conn *".into())
    );
    assert!(t
        .parse_type("struct nope *")
        .unwrap_err()
        .contains("isn't declared"));
    let (name, ty) = t.parse_decl("unsigned long long (*table)[3]").unwrap();
    assert_eq!((name.as_str(), t.size_of(&ty)), ("table", Some(8)));
    assert!(t.parse_type("int x").is_err());
    assert!(t.parse_type("int[").is_err());
}

#[test]
fn removing_keeps_what_depends_on_it() {
    let mut t = lib(
        "x86_64-linux",
        "struct a { int x; }; struct b { struct a *p; }; typedef int myint;",
    );
    assert!(t.remove("struct a"));
    assert!(t.remove("myint"));
    assert!(!t.remove("nothing"));
    assert_eq!(t.size_of(&t.tag("a").unwrap()), None);
    assert_eq!(offsets(&t, "b").1, 8);
    assert!(!t.to_c().contains("myint"));
}

#[test]
fn hostile_input_never_panics() {
    let mut seed = 0x9e3779b97f4a7c15u64;
    let alphabet: &[&str] = &[
        "struct",
        "union",
        "enum",
        "{",
        "}",
        "(",
        ")",
        "[",
        "]",
        "*",
        ";",
        ",",
        ":",
        "int",
        "char",
        "x",
        "y",
        "typedef",
        "=",
        "1",
        "0x10",
        "-",
        "sizeof",
        "#define A 1\n",
        "#if A\n",
        "#endif\n",
        "__attribute__((packed))",
        "...",
        "long",
        "unsigned",
        "#pragma pack(push,1)\n",
        "A",
        "__builtin_offsetof(",
        ".",
        "'a'",
        "\"s\"",
        "/*",
        "*/",
        "\n",
    ];
    for _ in 0..3000 {
        let mut s = String::new();
        for _ in 0..40 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            s.push_str(alphabet[(seed % alphabet.len() as u64) as usize]);
            s.push(' ');
        }
        let mut t = Types::default();
        t.declare(&s);
        let _ = t.to_c();
        let _ = t.parse_type(&s);
    }
    let deep = format!("int {}x{};", "(*".repeat(5000), ")".repeat(5000));
    Types::default().declare(&deep);
    let deep = format!("enum {{ A = {}1{} }};", "(".repeat(5000), ")".repeat(5000));
    Types::default().declare(&deep);
    let wide = format!("#define A B B\n#define B A A\nint x[{}];", "A+".repeat(200));
    Types::default().declare(&wide);
    let nested = (0..40)
        .map(|i| format!("struct s{i} {{ struct s{} a, b; }};", i + 1))
        .collect::<String>();
    Types::default().declare(&nested);
    let chain = (0..40)
        .map(|i| format!("struct c{} {{ struct c{i} a, b; }};", i + 1))
        .collect::<String>();
    let mut t = Types::default();
    t.declare(&format!("struct c0 {{ int x; }};{chain}"));
    assert_eq!(t.size_of(&t.tag("c20").unwrap()), Some(4 << 20));
}

#[test]
fn values_read_as_initializers() {
    let t = lib(
        "x86_64-linux",
        "enum mode { OFF, ON };
         struct cfg { short port; enum mode mode; char name[8]; unsigned flag : 1, level : 3; struct cfg *next; double ratio; };",
    );
    let mut b = vec![0u8; 40];
    b[0..2].copy_from_slice(&8080u16.to_le_bytes());
    b[4] = 1;
    b[8..11].copy_from_slice(b"srv");
    b[16] = 0b1011;
    b[24..32].copy_from_slice(&0x4010u64.to_le_bytes());
    b[32..40].copy_from_slice(&0.5f64.to_le_bytes());
    assert_eq!(
        t.format_value(&t.tag("cfg").unwrap(), &b),
        r#"{ .port = 8080, .mode = ON, .name = "srv", .flag = 1, .level = 5, .next = 0x4010, .ratio = 0.5 }"#
    );
    // Too few bytes is a question mark, not a panic.
    assert!(t
        .format_value(&t.tag("cfg").unwrap(), &b[..3])
        .contains('?'));
}

#[test]
fn headers_see_the_target() {
    let src = "#if defined(_WIN64)\nstruct w { int win; };\n#elif __SIZEOF_POINTER__ == 4\nstruct w { int small; };\n#else\nstruct w { long other; };\n#endif";
    let size = |t: &str| {
        let l = lib(t, src);
        (
            offsets(&l, "w").0[0].0.clone(),
            l.size_of(&l.tag("w").unwrap()),
        )
    };
    assert_eq!(size("x86_64-windows"), ("win".into(), Some(4)));
    assert_eq!(size("i386-linux"), ("small".into(), Some(4)));
    assert_eq!(size("aarch64-macos"), ("other".into(), Some(8)));
}
