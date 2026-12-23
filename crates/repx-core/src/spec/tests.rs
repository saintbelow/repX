use super::*;

/// How Ghidra's own C++ reads the vendored language files
/// (tools/make_spec_fixtures.sh, tools/ghidra_oracle/spec_dump.cc).
const GHIDRA: &str = include_str!("../../tests/fixtures/spec/ghidra_specs.txt");

/// The reference's blocks: header line and the lines under it.
fn blocks() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut out: Vec<(&str, Vec<&str>)> = Vec::new();
    for l in GHIDRA.lines() {
        if l.starts_with(' ') {
            if let Some(b) = out.last_mut() {
                b.1.push(l);
            }
        } else {
            out.push((l, Vec::new()));
        }
    }
    out
}

#[test]
fn bundle_holds_every_vendored_file() {
    assert!(paths().count() > 200);
    assert!(languages().len() >= 172);
    assert!(file("Features/Base/data/noReturnFunctionConstraints.xml").is_some());
}

#[test]
fn ldefs_read_as_ghidra_reads_them() {
    let mut seen = 0;
    for (head, lines) in blocks() {
        let Some(id) = head.strip_prefix("language ") else {
            continue;
        };
        let l = language(id).unwrap_or_else(|| panic!("{id} not read"));
        let want: String = std::iter::once(head)
            .chain(lines)
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(dump::language(l), want, "{id}");
        seen += 1;
    }
    // Every variant the vendored .ldefs define: Ghidra 12.0.3's 181 and the
    // 7 newer ones some families came with (third_party/ghidra/README.md).
    assert_eq!(seen, languages().len());
    assert_eq!(seen, 188);
}

/// A parameter entry Ghidra could only place inside registers (`~a|b`, the
/// .cspec naming a register wider than the entry): ours names one of them.
fn within(want: &str, got: &str) -> bool {
    let (w, g): (Vec<&str>, Vec<&str>) = (want.split(' ').collect(), got.split(' ').collect());
    w.len() == g.len()
        && w.iter().zip(&g).all(|(a, b)| {
            a == b
                || a.strip_prefix('~')
                    .is_some_and(|names| names.split('|').any(|n| n == *b))
        })
}

/// Compare one spec block; `sizes` lists what the .cspec gives, a subset of
/// Ghidra's (which fills the rest in from the processor's registers).
fn same_spec(want: &[&str], got: &str) -> Result<(), String> {
    let got: Vec<&str> = got.lines().skip(1).collect();
    if want.len() != got.len() {
        let only_ours: Vec<&&str> = got
            .iter()
            .filter(|g| !g.starts_with(" sizes") && !want.contains(g))
            .take(3)
            .collect();
        let only_ghidra: Vec<&&str> = want
            .iter()
            .filter(|w| !w.starts_with(" sizes") && !got.contains(w))
            .take(3)
            .collect();
        return Err(format!(
            "{} lines, Ghidra has {}: ours {only_ours:?}, Ghidra's {only_ghidra:?}",
            got.len(),
            want.len()
        ));
    }
    for (w, g) in want.iter().zip(&got) {
        if let (Some(w), Some(g)) = (w.strip_prefix(" sizes"), g.strip_prefix(" sizes")) {
            let ghidra: Vec<&str> = w.split_whitespace().collect();
            for kv in g.split_whitespace() {
                if !ghidra.contains(&kv) {
                    return Err(format!("sizes {kv} but Ghidra has{w}"));
                }
            }
            continue;
        }
        if w != g && !within(w, g) {
            return Err(format!("{g:?} where Ghidra has {w:?}"));
        }
    }
    Ok(())
}

#[test]
fn pspec_and_cspec_read_as_ghidra_reads_them() {
    let (mut same, mut errors, mut bad) = (0, 0, Vec::new());
    for (head, lines) in blocks() {
        let Some(rest) = head.strip_prefix("spec ") else {
            continue;
        };
        let (id, compiler) = rest.rsplit_once(' ').unwrap();
        let l = language(id).unwrap();
        // Every file reads, whether or not Ghidra could build the language.
        let p = l.pspec().unwrap_or_else(|e| panic!("{id}: {e}"));
        let c = l
            .cspec(compiler)
            .unwrap_or_else(|e| panic!("{id} {compiler}: {e}"));
        if lines.iter().any(|l| l.starts_with(" error ")) {
            errors += 1;
            continue;
        }
        let space = lines
            .iter()
            .find_map(|l| l.strip_prefix(" contextat "))
            .unwrap();
        // How SLEIGH lays the context variables out, a fact of the .sla.
        let fields: Vec<pspec::ContextField> = lines
            .iter()
            .filter_map(|l| l.strip_prefix(" contextbits "))
            .map(|l| {
                let f: Vec<&str> = l.split(' ').collect();
                pspec::ContextField {
                    name: f[0].to_string(),
                    word: f[1].parse().unwrap(),
                    shift: f[2].parse().unwrap(),
                    mask: u32::from_str_radix(&f[3][2..], 16).unwrap(),
                }
            })
            .collect();
        let want: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| !l.starts_with(" contextbits "))
            .collect();
        let ours = dump::spec(l, compiler, &p, &c, space, &fields);
        match same_spec(&want, &ours) {
            Ok(()) => same += 1,
            Err(e) => bad.push(format!("{id} {compiler}: {e}")),
        }
    }
    assert!(bad.is_empty(), "{} differ:\n{}", bad.len(), bad.join("\n"));
    // Every pair Ghidra 12.0.3 can build agrees. It can't build 60: the 56
    // ARM pairs whose .cspec (from a later Ghidra, like the rest of ARM's
    // files here) names a user operation 12.0.3's ARM .sla lacks, the three
    // newer languages it has no .sla for, and V850, whose .cspec names a
    // register its own .sla doesn't have.
    assert_eq!((same, errors), (223, 60));
}

/// Every truncation of a file, and single-byte changes through it, read to
/// a result or an error, never a panic.
fn hostile(text: &str, read: impl Fn(&str)) {
    let b = text.as_bytes();
    let step = (b.len() / 400).max(1);
    for k in (0..b.len()).step_by(step) {
        if let Ok(t) = std::str::from_utf8(&b[..k]) {
            read(t);
        }
    }
    let mut m = b.to_vec();
    for k in (0..m.len()).step_by(step) {
        let keep = m[k];
        for v in [b'<', b'>', b'"', b'0', b'/', b'&', b'x'] {
            m[k] = v;
            if let Ok(t) = std::str::from_utf8(&m) {
                read(t);
            }
        }
        m[k] = keep;
    }
}

#[test]
fn damaged_language_files_are_errors_not_panics() {
    let x86 = language("x86:LE:64:default").unwrap();
    hostile(language_file("x86", "x86.ldefs").unwrap(), |t| {
        let _ = ldefs::parse(t);
    });
    hostile(language_file("x86", &x86.processorspec).unwrap(), |t| {
        let _ = pspec::parse(t);
    });
    hostile(language_file("x86", "x86-64-gcc.cspec").unwrap(), |t| {
        let _ = cspec::parse(t);
    });
    hostile(language_file("x86", "x86.opinion").unwrap(), |t| {
        let _ = opinion::parse(t);
    });
    hostile(
        file("Processors/x86/data/patterns/x86-64gcc_patterns.xml").unwrap(),
        |t| {
            let _ = patterns::read(t);
        },
    );
    hostile(
        file("Processors/x86/data/patterns/patternconstraints.xml").unwrap(),
        |t| {
            let _ = patterns::files_in(t, "x86:LE:64:default", "gcc");
        },
    );
    hostile(
        file("Features/Base/data/ElfFunctionsThatDoNotReturn").unwrap(),
        |t| {
            let mut n = noreturn::Names::default();
            noreturn::read_list(t, &mut n);
        },
    );
    for ok in ["", "0x", "*", "0x.f 1010....", "0x90 # nop\n *0xc3"] {
        assert!(patterns::Ditted::parse(ok).is_ok(), "{ok:?}");
    }
    for bad in ["0x1", "0x1g", "0101", "z", "0x.", "01x", "0"] {
        assert!(patterns::Ditted::parse(bad).is_err(), "{bad:?}");
    }
    let bundle_split = split(&[5, 0, 0, 0, b'a']);
    assert!(bundle_split.is_empty());
}

/// The language and compiler Ghidra 12.0.3's loaders chose for each test
/// fixture (tools/make_spec_fixtures.sh).
const LOADED: &str = include_str!("../../tests/fixtures/spec/ghidra_languages.txt");

#[test]
fn opinions_choose_the_language_ghidras_loaders_do() {
    let (mut same, mut bad) = (0, Vec::new());
    for line in LOADED.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let path = format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), f[0]);
        let bytes = std::fs::read(&path).unwrap();
        let p = crate::parse::parse(&bytes).unwrap_or_else(|| panic!("{}", f[0]));
        let got = for_file(&bytes, &p);
        if got == Some((f[1], f[2])) {
            same += 1;
        } else {
            bad.push(format!("{}: {got:?}, Ghidra {} {}", f[0], f[1], f[2]));
        }
    }
    assert!(bad.is_empty(), "{} differ:\n{}", bad.len(), bad.join("\n"));
    assert_eq!(same, LOADED.lines().count());
}

#[test]
fn decompiler_conventions_are_ghidras_default_models() {
    // The integer argument registers and preserved registers repX's
    // decompiler uses, as Ghidra's own C++ reads the default model.
    use crate::{format::Format, Arch};
    for (arch, format) in [
        (Arch::X86_64, Format::Elf),
        (Arch::X86_64, Format::Pe),
        (Arch::X86_64, Format::MachO),
        (Arch::X86, Format::Elf),
        (Arch::X86, Format::Pe),
        (Arch::AArch64, Format::Elf),
        (Arch::AArch64, Format::Pe),
        (Arch::AArch64, Format::MachO),
    ] {
        let a = abi::of(arch, format).unwrap();
        let head = format!("spec {} {}", a.language, a.compiler);
        let (_, lines) = blocks().into_iter().find(|b| b.0 == head).unwrap();
        let default = lines
            .iter()
            .find_map(|l| l.strip_prefix(" default "))
            .unwrap();
        assert_eq!(a.model, default);
        let start = format!(" model {default} ");
        let model: Vec<&str> = lines
            .iter()
            .skip_while(|l| !l.starts_with(&start))
            .skip(1)
            .take_while(|l| l.starts_with("  "))
            .copied()
            .collect();
        let args: Vec<u8> = model
            .iter()
            .filter_map(|l| l.strip_prefix("  in general "))
            .filter_map(|l| abi::gpr(arch, l.split(' ').next()?))
            .collect();
        let mut saved: Vec<u8> = model
            .iter()
            .filter_map(|l| l.strip_prefix("  effect unaffected "))
            .filter_map(|r| abi::gpr(arch, r))
            .filter(|r| arch == Arch::AArch64 || *r != 4)
            .collect();
        if arch == Arch::AArch64 {
            saved.push(18);
        }
        saved.sort_unstable();
        saved.dedup();
        assert_eq!((&a.args, &a.saved), (&args, &saved), "{arch:?} {format:?}");
    }
}

#[test]
fn x86_conventions_registers_are_ghidras() {
    // conv.rs names fastcall and thiscall by these models' registers.
    use crate::Arch;
    for compiler in ["windows", "gcc"] {
        let c = abi::cspec("x86:LE:32:default", compiler).unwrap();
        let head = format!("spec x86:LE:32:default {compiler}");
        let (_, lines) = blocks().into_iter().find(|b| b.0 == head).unwrap();
        for model in ["__fastcall", "__thiscall"] {
            let Some(m) = c.model(model) else { continue };
            let start = format!(" model {model} ");
            let want: Vec<u8> = lines
                .iter()
                .skip_while(|l| !l.starts_with(&start))
                .skip(1)
                .take_while(|l| l.starts_with("  "))
                .filter_map(|l| l.strip_prefix("  in general "))
                .filter_map(|l| abi::gpr(Arch::X86, l.split(' ').next()?))
                .collect();
            assert_eq!(abi::int_args(Arch::X86, m), want, "{compiler} {model}");
            // Microsoft's pass `this` (and fastcall's first two) in
            // registers; gcc's __thiscall passes it on the stack.
            assert_eq!(want.is_empty(), compiler == "gcc" && model == "__thiscall");
        }
    }
}
