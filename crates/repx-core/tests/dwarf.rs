//! DWARF, against tests/fixtures/debug.c and what llvm-dwarfdump reads from
//! the same files (tools/make_debug_fixtures.sh): DWARF 5 for x86-64 and
//! AArch64, DWARF 4 for x86-64.

use repx_core::image::Image;

const ALL: [&str; 3] = ["libdebug_x64.so", "libdebug_a64.so", "libdebug4_x64.so"];

fn bytes(file: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{file}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}
fn debug(file: &str) -> repx_core::dwarf::Debug {
    repx_core::dwarf::read(&Image::load(&bytes(file)).unwrap()).unwrap()
}

#[test]
fn line_tables_agree_with_llvm_dwarfdump() {
    for f in ALL {
        let d = debug(f);
        let want = std::fs::read_to_string(format!(
            "{}/tests/fixtures/{f}.lines",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let v4 = f.contains("debug4");
        let rows: Vec<String> = d
            .lines
            .iter()
            .map(|l| {
                format!(
                    "0x{:016x} {} {} {} {}",
                    l.addr,
                    l.line,
                    l.column,
                    l.file + v4 as u32,
                    l.stmt as u8
                )
            })
            .collect();
        let want: Vec<&str> = want.lines().collect();
        assert_eq!(rows.len(), want.len(), "{f}");
        for (got, want) in rows.iter().zip(&want) {
            assert_eq!(got, want, "{f}");
        }
        assert_eq!(
            d.files
                .iter()
                .map(|x| x.trim_start_matches("./"))
                .collect::<Vec<_>>(),
            ["debug.c", "debug_util.h"],
            "{f}"
        );
    }
}

#[test]
fn functions_have_their_prototypes_and_lines() {
    for f in ALL {
        let d = debug(f);
        let got: Vec<String> = d
            .functions
            .iter()
            .map(|x| format!("{} @{}", d.prototype(x), x.line))
            .collect();
        assert_eq!(
            got,
            [
                "int packet_ok(const struct packet *p, int limit) @38",
                "int run_handler(struct packet *p, void *ctx) @44",
                "long sum_history(const struct packet *p, enum mode m) @52",
                "struct packet *chain(struct packet *a, struct packet *b) @59",
            ],
            "{f}"
        );
        // Each function's code is where its symbol says.
        let im = Image::load(&bytes(f)).unwrap();
        for x in &d.functions {
            assert_eq!(im.names.get(&x.addr), Some(&x.name), "{f}: {}", x.name);
            assert!(x.end > x.addr);
        }
    }
}

#[test]
fn inlined_calls_and_locals() {
    for f in ALL {
        let d = debug(f);
        let ok = &d.functions[0];
        let mut inl: Vec<(String, u64, String)> = ok
            .inlined
            .iter()
            .map(|i| {
                (
                    i.name.clone(),
                    i.line,
                    i.file.trim_start_matches("./").to_string(),
                )
            })
            .collect();
        inl.sort();
        assert_eq!(
            inl,
            [
                ("checksum8".into(), 40, "debug.c".into()),
                ("clamp".into(), 39, "debug.c".into())
            ],
            "{f}"
        );
        assert!(
            ok.inlined.iter().all(|i| !i.ranges.is_empty()
                && i.ranges.iter().all(|r| r.0 >= ok.addr && r.1 <= ok.end)),
            "{f}"
        );
        let locals: Vec<&str> = ok.locals.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(locals, ["i", "len", "s", "sum"], "{f}");
        // A static local has an address, as a global does.
        let calls = &d.functions[1].locals[0];
        assert_eq!(calls.name, "calls");
        assert!(calls.addr.is_some(), "{f}");
    }
}

#[test]
fn globals_and_types_as_c() {
    for f in ALL {
        let d = debug(f);
        let im = Image::load(&bytes(f)).unwrap();
        let g: Vec<String> = d.globals.iter().map(|g| d.c_type(g.ty, &g.name)).collect();
        assert_eq!(
            g,
            [
                "const char g_name[11]",
                "volatile int g_count",
                "struct packet g_head"
            ],
            "{f}"
        );
        for x in &d.globals {
            assert_eq!(
                im.names.get(&x.addr.unwrap()),
                Some(&x.name),
                "{f}: {} is where its symbol is",
                x.name
            );
        }
        let c = d.declarations();
        for want in [
            "enum mode { MODE_OFF = 0, MODE_READ = 2, MODE_WRITE = 4, MODE_ALL = 6 };",
            "    unsigned int mode : 3;",
            "union value {",
            "typedef int (*handler_fn)(int, void *);",
            "    handler_fn on_done;",
            "    long history[3];",
        ] {
            assert!(c.contains(want), "{f}: no {want:?} in\n{c}");
        }
        // repX's own C reader takes all of it.
        let mut t = repx_core::types::Types::new(repx_core::types::Target::of(
            im.arch(),
            im.program.format,
        ));
        let r = t.declare(&c);
        assert!(r.problems.is_empty(), "{f}: {:?}", r.problems);
        // And lays struct packet out as the compiler did: DWARF says 64 bytes.
        let ty = t.parse_type("struct packet").unwrap();
        assert_eq!(t.size_of(&ty), Some(64), "{f}");
    }
}

#[test]
fn damaged_debug_information_never_panics() {
    let b = bytes("libdebug_x64.so");
    let im = Image::load(&b).unwrap();
    let info = im
        .program
        .sections
        .iter()
        .find(|s| s.name == ".debug_info")
        .unwrap();
    let line = im
        .program
        .sections
        .iter()
        .find(|s| s.name == ".debug_line")
        .unwrap();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for (sec, n) in [(info, 300), (line, 300)] {
        for k in 0..n {
            let mut m = b.clone();
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let at = sec.offset as usize + (seed as usize) % sec.size as usize;
            m[at] = (seed >> 32) as u8;
            if k % 3 == 0 {
                // Cut the section short, too.
                let cut = sec.offset as usize + (seed as usize >> 8) % sec.size as usize;
                for x in &mut m[cut..sec.offset as usize + sec.size as usize] {
                    *x = 0xff;
                }
            }
            if let Some(im) = Image::load(&m) {
                if let Some(d) = repx_core::dwarf::read(&im) {
                    let _ = d.declarations();
                    for f in &d.functions {
                        let _ = d.prototype(f);
                    }
                }
            }
        }
    }
}
