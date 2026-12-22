//! The decompiler reading through declared types.

use repx_core::analysis::Analysis;
use repx_core::decompile::decompile;
use repx_core::image::Image;

const HEADER: &str = "
enum state { IDLE, BUSY = 3, DONE };
struct hdr { unsigned short kind; unsigned int len; };
struct conn {
    int fd;
    enum state state;
    struct hdr hdr;
    long sent[4];
    struct conn *next;
    char name[16];
};
struct config { int port; int retries; struct conn *first; };
extern struct config g_config;
int conn_fd(struct conn *c);
long total_sent(struct conn *c, int n);
int count_busy(struct conn *c);
void finish(struct conn *c);
int first_port(void);
void send_hdr(struct hdr *h);
void announce(struct conn *c);
";

fn typed(bytes: &[u8]) -> Analysis {
    let mut a = Analysis::run(Image::load(bytes).unwrap());
    let d = a.types.lib.declare(HEADER);
    assert!(d.problems.is_empty(), "{:?}", d.problems);
    a
}

fn show(a: &Analysis, name: &str) -> String {
    decompile(a, a.find(name).unwrap()).text()
}

fn both() -> [Analysis; 2] {
    [
        typed(include_bytes!("fixtures/types_x64.o")),
        typed(include_bytes!("fixtures/types_a64.o")),
    ]
}

#[test]
fn signatures_name_and_type_parameters() {
    for a in both() {
        let t = show(&a, "conn_fd");
        assert!(t.starts_with("int conn_fd(struct conn *c)"), "{t}");
        assert!(t.contains("return c->fd;"), "{t}");
        assert!(show(&a, "finish").starts_with("void finish(struct conn *c)"));
    }
}

#[test]
fn members_arrays_enums_and_globals() {
    for a in both() {
        let t = show(&a, "finish");
        for want in ["c->state = DONE;", "c->hdr.len = 0;", "c->name[0] = 0;"] {
            assert!(t.contains(want), "{want} in\n{t}");
        }
        let t = show(&a, "count_busy");
        assert!(t.contains("c = c->next;") && t.contains("== BUSY"), "{t}");
        let t = show(&a, "first_port");
        assert!(
            t.contains("g_config.first->fd") && t.contains("g_config.port"),
            "{t}"
        );
        assert!(show(&a, "announce").contains("send_hdr(&c->hdr);"));
    }
}

#[test]
fn pointer_steps_count_elements() {
    let [x64, a64] = both();
    assert!(show(&x64, "total_sent").contains("c->sent["));
    // AArch64 walks the array with a pointer: it is typed, and its steps are
    // elements, as C counts them.
    let t = show(&a64, "total_sent");
    assert!(
        t.contains("long *v") && t.contains("= c->sent;") && t.contains("++;"),
        "{t}"
    );
    assert!(!t.contains("+= 8"), "{t}");
}

#[test]
fn without_types_nothing_changes() {
    let a = Analysis::run(Image::load(include_bytes!("fixtures/types_x64.o")).unwrap());
    let t = show(&a, "conn_fd");
    assert!(t.contains("*(u32 *)a1") && !t.contains("->"), "{t}");
}
