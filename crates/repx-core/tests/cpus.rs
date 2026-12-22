//! SLEIGH decoders against LLVM, one language variant at a time.
//!
//! `fixtures/cpus/make.sh` compiles `corpus.c` with clang for each target at
//! -O2 and -O0 and keeps llvm-objdump's listing. Every instruction LLVM
//! lists is decoded here from the object's own bytes: lengths must agree
//! exactly, and mnemonics must agree once each CPU's alias table (Ghidra and
//! LLVM spell some instructions differently) is applied. Full-text agreement
//! is measured and printed (`cargo test --test cpus -- --nocapture`); it is
//! held to a floor so it can't regress, but differences there are spelling
//! (`r0,r1` against `r0, r1`, `#0x10` against `#16`, register aliases).

use repx_core::sleigh::{Ctx, Language};
use std::collections::HashMap;

struct Case {
    /// Fixture stem in `tests/fixtures/cpus/`.
    file: &'static str,
    lang: &'static str,
    /// Bytes per listed address unit (BPF lists instruction numbers).
    unit: u64,
    /// `(LLVM, Ghidra)` mnemonic pairs that name the same instruction.
    aliases: &'static [(&'static str, &'static str)],
    /// Mnemonic spelling rules applied to both sides first.
    norm: fn(&str) -> String,
    /// LLVM's mnemonic, read from its text (most CPUs: the first word).
    read: fn(&str) -> String,
    /// Least full-text agreement, in percent.
    text_floor: f64,
}

fn lower(m: &str) -> String {
    m.to_ascii_lowercase()
}

fn first_word(text: &str) -> String {
    text.split_whitespace().next().unwrap_or("").to_string()
}

#[derive(Default, Debug)]
struct Score {
    n: u64,
    len: u64,
    mnemonic: u64,
    text: u64,
    diffs: HashMap<String, (u64, String)>,
}

/// Canonical text for comparing operands: lower case, no spaces or `#`/`$`,
/// numbers in decimal.
fn canon(s: &str) -> String {
    let s = s.to_ascii_lowercase().replace(['#', '$', ' ', '\t'], "");
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let neg = b[i] == b'-' && b.get(i + 1).is_some_and(u8::is_ascii_digit);
        let start = if neg { i + 1 } else { i };
        let prev_ident = i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if !prev_ident && b.get(start).is_some_and(u8::is_ascii_digit) {
            let (v, n) = if b[start..].starts_with(b"0x") {
                let e = b[start + 2..]
                    .iter()
                    .position(|c| !c.is_ascii_hexdigit())
                    .map_or(b.len(), |p| start + 2 + p);
                (i128::from_str_radix(&s[start + 2..e], 16).unwrap_or(0), e)
            } else {
                let e = b[start..]
                    .iter()
                    .position(|c| !c.is_ascii_digit())
                    .map_or(b.len(), |p| start + p);
                (s[start..e].parse::<i128>().unwrap_or(0), e)
            };
            out.push_str(&(if neg { -v } else { v }).to_string());
            i = n;
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn check(c: &Case, opt: &str) -> Score {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cpus/");
    let obj = std::fs::read(format!("{dir}{}-{opt}.o", c.file)).unwrap();
    let dis = std::fs::read_to_string(format!("{dir}{}-{opt}.dis", c.file)).unwrap();
    let p = repx_core::parse::parse(&obj).expect("object parses");
    let lang = Language::get(c.lang).unwrap_or_else(|| panic!("{} isn't embedded", c.lang));
    let mut s = Score::default();
    let mut sec = None;
    // Context set by earlier instructions (Thumb IT blocks).
    let mut pending: HashMap<u64, Vec<(u16, u16, u64)>> = HashMap::new();
    for line in dis.lines() {
        if let Some(name) = line.strip_prefix("Disassembly of section ") {
            sec = p
                .sections
                .iter()
                .find(|x| x.name == name.trim_end_matches(':'));
            pending.clear();
            continue;
        }
        let Some(sec) = sec else { continue };
        let Some((addr, rest)) = line.trim_start().split_once(':') else {
            continue;
        };
        // BPF numbers its instructions in decimal.
        let radix = if c.unit == 8 { 10 } else { 16 };
        let Ok(addr) = u64::from_str_radix(addr, radix) else {
            continue;
        };
        let rest = rest.trim_start_matches([' ', '\t']);
        let Some((raw, text)) = rest.split_once('\t') else {
            continue;
        };
        // Hexagon prints the bytes, then the word again before the text.
        let text = if c.file == "hexagon" {
            text.split_once(|ch: char| !ch.is_ascii_hexdigit())
                .map_or("", |x| x.1)
        } else {
            text
        };
        // Drop symbolic targets (`0x10 <add3>`) and comments (`@ 0x290`).
        let text = match text
            .trim_end()
            .strip_suffix('>')
            .and_then(|t| t.rsplit_once(" <"))
        {
            Some((t, _)) => t,
            None => text,
        };
        let text = text.split("\t@ ").next().unwrap();
        let text = text.split("  @ ").next().unwrap().trim();
        let want_len = raw.split_whitespace().map(str::len).sum::<usize>() / 2;
        let first = text.split_whitespace().next().unwrap_or("");
        // Data LLVM shows inside code, and bytes it can't decode.
        if want_len == 0
            || text.contains("<unknown>")
            || matches!(first, ".word" | ".short" | ".byte" | ".long" | ".inst")
        {
            continue;
        }
        let va = addr * c.unit;
        let off = (sec.offset + va) as usize;
        let end = (sec.offset + sec.size) as usize;
        let bytes = &obj[off..end];
        let mut ctx: Ctx = lang.default_context();
        for &(a, b, v) in pending.get(&va).into_iter().flatten() {
            ctx.set(a, b, v);
        }
        s.n += 1;
        let got = lang.decode_in(bytes, va, ctx);
        let (glen, gtext) = match &got {
            Some((i, commits)) => {
                for cm in commits {
                    pending
                        .entry(cm.addr)
                        .or_default()
                        .push((cm.start, cm.end, cm.value));
                }
                (i.len as usize, i.to_string())
            }
            None => (0, "(none)".into()),
        };
        let gm = gtext.split_whitespace().next().unwrap_or("");
        let first = (c.read)(text);
        let (wm, gm) = ((c.norm)(&first), (c.norm)(gm));
        let len_ok = glen == want_len;
        let mn_ok = wm == gm || c.aliases.iter().any(|(l, g)| *l == wm && *g == gm);
        let text_ok = canon(text) == canon(&gtext);
        s.len += len_ok as u64;
        s.mnemonic += mn_ok as u64;
        s.text += text_ok as u64;
        if !len_ok || !mn_ok {
            let key = format!("{}{wm} -> {gm}", if len_ok { "" } else { "LEN " });
            let e = s.diffs.entry(key).or_insert((
                0,
                format!(
                    "{:02x?} llvm `{text}` repx `{gtext}`",
                    &bytes[..want_len.min(bytes.len())]
                ),
            ));
            e.0 += 1;
        }
    }
    s
}

fn run(cases: &[Case]) {
    let mut failed = Vec::new();
    for c in cases {
        for opt in ["O2", "O0"] {
            let s = check(c, opt);
            let pct = |x: u64| 100.0 * x as f64 / s.n.max(1) as f64;
            println!(
                "{:<26} {:<9} {opt}: {:>5} insns | length {:.2}% | mnemonic {:.2}% | text {:.2}%",
                c.lang,
                c.file,
                s.n,
                pct(s.len),
                pct(s.mnemonic),
                pct(s.text)
            );
            let mut d: Vec<_> = s.diffs.iter().collect();
            d.sort_by_key(|x| std::cmp::Reverse(x.1 .0));
            for (k, (n, ex)) in d.iter().take(12) {
                println!("    {n:>4}  {k:<28} {ex}");
            }
            if s.n < 100 || s.len != s.n || s.mnemonic != s.n || pct(s.text) < c.text_floor {
                failed.push(format!("{} {opt}", c.file));
            }
        }
    }
    assert!(failed.is_empty(), "disagreements with LLVM: {failed:?}");
}

/// Check one language variant on its -O2 and -O0 fixtures.
fn llvm(
    file: &'static str,
    lang: &'static str,
    unit: u64,
    aliases: &'static [(&'static str, &'static str)],
    norm: fn(&str) -> String,
    text_floor: f64,
) {
    llvm_reading(file, lang, unit, aliases, norm, first_word, text_floor);
}

/// The same, for a CPU whose LLVM syntax isn't mnemonic-first.
fn llvm_reading(
    file: &'static str,
    lang: &'static str,
    unit: u64,
    aliases: &'static [(&'static str, &'static str)],
    norm: fn(&str) -> String,
    read: fn(&str) -> String,
    text_floor: f64,
) {
    run(&[Case {
        file,
        lang,
        unit,
        aliases,
        norm,
        read,
        text_floor,
    }]);
}

// MIPS: LLVM prints the assembler's macros; Ghidra prints `li` for an
// `addiu` from $zero and the base instruction otherwise.
const MIPS: &[(&str, &str)] = &[
    ("addiu", "li"),
    ("move", "or"),
    ("move", "addu"),
    ("move", "daddu"),
    ("beqz", "beq"),
    ("bnez", "bne"),
    ("negu", "subu"),
    ("dnegu", "dsubu"),
    ("not", "nor"),
    ("b", "beq"),
];

#[test]
fn sleigh_mips_be32() {
    llvm("mips", "MIPS:BE:32:default", 1, MIPS, lower, 9.0);
}

#[test]
fn sleigh_mips_le32() {
    llvm("mipsel", "MIPS:LE:32:default", 1, MIPS, lower, 9.0);
}

#[test]
fn sleigh_mips_be64() {
    llvm("mips64", "MIPS:BE:64:default", 1, MIPS, lower, 14.0);
}

#[test]
fn sleigh_mips_le64() {
    llvm("mips64el", "MIPS:LE:64:default", 1, MIPS, lower, 14.0);
}

// ARM: Ghidra spells shifts as `mov` with a shifted operand, the stack
// forms as `stmdb`/`ldmia`, `mov` between registers as `cpy`, and puts a
// dot before a Thumb IT condition (`bx.lt`); LLVM uses UAL aliases.
const ARM: &[(&str, &str)] = &[
    ("mov", "cpy"),
    ("lsl", "mov"),
    ("lsr", "mov"),
    ("asr", "mov"),
    ("ror", "mov"),
    ("rrx", "mov"),
    ("lsls", "movs"),
    ("lsrs", "movs"),
    ("asrs", "movs"),
    ("add", "adr"),
    ("sub", "adr"),
    ("push", "stmdb"),
    ("pop", "ldmia"),
    ("str", "push"),
    ("ldr", "pop"),
    ("vorr", "vmov"),
    ("vmov.32", "vmov.s32"),
    ("vldr", "vldr.64"),
    ("vldr", "vldr.32"),
    ("vstr", "vstr.64"),
    ("vstr", "vstr.32"),
    ("vpush", "vstmdb"),
    ("vpop", "vldmia"),
    // Ghidra's Thumb `vcmp` reads the E bit at the ARM-mode position.
    ("vcmp.f64", "vcmpe.f64"),
    ("vcmp.f32", "vcmpe.f32"),
];

/// Lower case, no `.w`/`.n` width, no dot before an IT condition, and the
/// `lo`/`hs` condition names as `cc`/`cs`.
fn arm(m: &str) -> String {
    let mut m = m.to_ascii_lowercase();
    for w in [".w", ".n"] {
        if let Some(x) = m.strip_suffix(w) {
            m = x.to_string();
        }
    }
    const CONDS: [&str; 16] = [
        "eq", "ne", "cs", "cc", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
        "le",
    ];
    if let Some((base, c)) = m.rsplit_once('.') {
        if CONDS.contains(&c) {
            m = format!("{base}{c}");
        }
    }
    for (from, to) in [("lo", "cc"), ("hs", "cs")] {
        if m.len() > 2 && m.ends_with(from) {
            m.truncate(m.len() - 2);
            m.push_str(to);
        }
    }
    m
}

// RISC-V: Ghidra names compressed instructions (`c.add`, `c.lwsp`);
// LLVM prints the base instruction or a pseudo-instruction.
const RISCV: &[(&str, &str)] = &[
    ("addi", "addi16sp"),
    ("addi", "addi4spn"),
    ("lw", "lwsp"),
    ("sw", "swsp"),
    ("ld", "ldsp"),
    ("sd", "sdsp"),
    ("fld", "fldsp"),
    ("fsd", "fsdsp"),
    ("flw", "flwsp"),
    ("fsw", "fswsp"),
    ("li", "addi"),
    ("li", "lui"),
    ("mv", "addi"),
    ("nop", "addi"),
    ("ret", "jr"),
    ("ret", "jalr"),
    ("jr", "jalr"),
    ("j", "jal"),
    ("beqz", "beq"),
    ("bnez", "bne"),
    ("blez", "bge"),
    ("bgez", "bge"),
    ("bltz", "blt"),
    ("bgtz", "blt"),
    ("bgt", "blt"),
    ("ble", "bge"),
    ("bgtu", "bltu"),
    ("bleu", "bgeu"),
    ("seqz", "sltiu"),
    ("snez", "sltu"),
    ("sltz", "slt"),
    ("sgtz", "slt"),
    ("neg", "sub"),
    ("negw", "subw"),
    ("not", "xori"),
    ("sext.w", "addiw"),
    ("zext.b", "andi"),
    ("fmv.d", "fsgnj.d"),
    ("fmv.s", "fsgnj.s"),
    ("fneg.d", "fsgnjn.d"),
    ("fneg.s", "fsgnjn.s"),
    ("fabs.d", "fsgnjx.d"),
    ("fabs.s", "fsgnjx.s"),
    ("frflags", "csrrs"),
    ("fsflags", "csrrw"),
    ("call", "auipc"),
    ("tail", "auipc"),
];

fn riscv(m: &str) -> String {
    let m = m.to_ascii_lowercase();
    m.strip_prefix("c.").map_or(m.clone(), str::to_string)
}

// PowerPC: LLVM prints extended mnemonics (`mr`, `nop`, `slwi`, `bt 2`),
// Ghidra the base instruction or its own extended form.
const PPC: &[(&str, &str)] = &[
    ("nop", "ori"),
    ("mr", "or"),
    ("mr.", "or."),
    ("not", "nor"),
    ("addi", "subi"),
    ("addis", "subis"),
    ("addic", "subic"),
    ("sub", "subf"),
    ("sub.", "subf."),
    ("subc", "subfc"),
    ("sube", "subfe"),
    ("mflr", "mfspr"),
    ("mtlr", "mtspr"),
    ("mfctr", "mfspr"),
    ("mtctr", "mtspr"),
    ("mfxer", "mfspr"),
    ("mtxer", "mtspr"),
    ("slwi", "rlwinm"),
    ("srwi", "rlwinm"),
    ("rotlwi", "rlwinm"),
    ("clrlwi", "rlwinm"),
    ("clrrwi", "rlwinm"),
    ("extlwi", "rlwinm"),
    ("rotlw", "rlwnm"),
    ("inslwi", "rlwimi"),
    ("insrwi", "rlwimi"),
    ("sldi", "rldicr"),
    ("srdi", "rldicl"),
    ("clrldi", "rldicl"),
    ("clrrdi", "rldicr"),
    ("rotldi", "rldicl"),
    ("extldi", "rldicr"),
    ("insrdi", "rldimi"),
    ("rotld", "rldcl"),
    ("cmpw", "cmpw"),
    ("bcl", "bl"),
    ("xxswapd", "xxpermdi"),
    ("xxmrghd", "xxpermdi"),
    ("xxmrgld", "xxpermdi"),
    ("xxlnot", "xxlnor"),
    ("mtvsrd", "mtvsrd"),
    ("crclr", "crxor"),
    ("crset", "creqv"),
    ("crmove", "cror"),
    ("crnot", "crnor"),
    ("vmr", "vor"),
    ("vnot", "vnor"),
    ("mffprwz", "mfvsrwz"),
    ("mffprd", "mfvsrd"),
    ("mtfprd", "mtvsrd"),
    ("mtfprwa", "mtvsrwa"),
    ("mtfprwz", "mtvsrwz"),
];

/// LLVM spells a branch on a condition-register bit `bt 2`/`bf 0`; Ghidra
/// names the condition. Both are the same `bc` instruction.
fn ppc(m: &str) -> String {
    let m = m.to_ascii_lowercase();
    let base = m.trim_end_matches(['+', '-']);
    let conds = [
        "lt", "gt", "eq", "so", "ge", "le", "ne", "ns", "un", "nu", "nl", "ng",
    ];
    for (prefix, rest) in [
        ("b", base.strip_prefix('b')),
        ("bt", base.strip_prefix("bt")),
        ("bf", base.strip_prefix("bf")),
    ] {
        let _ = prefix;
        if let Some(r) = rest {
            for c in conds {
                if let Some(tail) = r.strip_prefix(c) {
                    if ["", "a", "l", "la", "lr", "lrl", "ctr", "ctrl"].contains(&tail) {
                        return format!("bc{tail}");
                    }
                }
            }
            if ["", "a", "l", "la", "lr", "lrl", "ctr", "ctrl"].contains(&r) && prefix != "b" {
                return format!("bc{r}");
            }
        }
    }
    base.to_string()
}

// SPARC: Ghidra names the V9 predicted branches `bp<cc>,pt`, loads and
// stores by width (`lduw`, `stw`), and `call reg` as `jmpl`.
const SPARC: &[(&str, &str)] = &[
    ("ld", "lduw"),
    ("st", "stw"),
    ("addxcc", "addccc"),
    ("subxcc", "subccc"),
    ("addx", "addc"),
    ("subx", "subc"),
    ("call", "jmpl"),
    ("jmp", "jmpl"),
    ("ret", "jmpl"),
    ("retl", "jmpl"),
    ("stx", "clrx"),
    ("st", "clr"),
    ("stb", "clrb"),
    ("sth", "clrh"),
    ("mov", "or"),
    ("cmp", "subcc"),
    ("tst", "orcc"),
    ("clr", "or"),
    ("neg", "sub"),
    ("not", "xnor"),
    ("inc", "add"),
    ("dec", "sub"),
];

/// No `,pt`/`,pn`/`,a` hints, and `bp<cc>` (V9 BPcc) read as `b<cc>`.
fn sparc(m: &str) -> String {
    let m = m.to_ascii_lowercase();
    let m = m.split(',').next().unwrap_or("").to_string();
    let conds = [
        "a", "n", "ne", "e", "g", "le", "ge", "l", "gu", "leu", "cc", "cs", "pos", "neg", "vc",
        "vs",
    ];
    if let Some(c) = m.strip_prefix("bp") {
        if conds.contains(&c) {
            return format!("b{c}");
        }
    }
    m
}

// AVR: Ghidra prints the instruction a mnemonic is an alias of (`clr` is
// `eor r,r`, `breq` is `brbs` on Z).
const AVR: &[(&str, &str)] = &[
    ("rol", "adc"),
    ("lsl", "add"),
    ("clr", "eor"),
    ("tst", "and"),
    ("ser", "ldi"),
    ("ldi", "ser"),
    ("std", "st"),
    ("ldd", "ld"),
    ("breq", "brbs"),
    ("brne", "brbc"),
    ("brcs", "brbs"),
    ("brcc", "brbc"),
    ("brlo", "brbs"),
    ("brsh", "brbc"),
    ("brmi", "brbs"),
    ("brpl", "brbc"),
    ("brlt", "brbs"),
    ("brge", "brbc"),
    ("brvs", "brbs"),
    ("brvc", "brbc"),
    ("brhs", "brbs"),
    ("brhc", "brbc"),
    ("brts", "brbs"),
    ("brtc", "brbc"),
    ("brie", "brbs"),
    ("brid", "brbc"),
    ("sec", "bset"),
    ("clc", "bclr"),
    ("sei", "bset"),
    ("cli", "bclr"),
    ("sbr", "ori"),
    ("cbr", "andi"),
];

// MSP430: Ghidra shows every word operation with `.W` and spells some
// emulated instructions where LLVM spells the real one, and the reverse.
const MSP430: &[(&str, &str)] = &[
    ("clr", "mov"),
    ("add", "rla"),
    ("addc", "rlc"),
    ("rla", "add"),
    ("inc", "add"),
    ("incd", "add"),
    ("dec", "sub"),
    ("decd", "sub"),
    ("tst", "cmp"),
    ("inv", "xor"),
    ("br", "mov"),
    ("ret", "mov"),
    ("pop", "mov"),
    ("nop", "mov"),
    ("adc", "addc"),
    ("sbc", "subc"),
    ("clrc", "bic"),
    ("setc", "bis"),
    ("clrz", "bic"),
    ("setz", "bis"),
    ("clrn", "bic"),
    ("setn", "bis"),
    ("dint", "bic"),
    ("eint", "bis"),
    ("jlo", "jnc"),
    ("jhs", "jc"),
    ("jeq", "jz"),
    ("jne", "jnz"),
    ("jnc", "jlo"),
    ("jc", "jhs"),
];

/// Hexagon: LLVM prints the algebraic syntax (`r0 = add(r1,#4)`), Ghidra
/// a mnemonic first (`add R0,R1,#0x4`). This reads LLVM's mnemonic out of
/// the first instruction on the line: the operation called, or `assign`
/// for a plain transfer, with a compound assignment's operator appended
/// (`mpyi+=`) as Ghidra writes it.
fn hexagon_llvm(text: &str) -> String {
    let t = text.trim().trim_start_matches('{').trim();
    let t = t
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('}')
        .trim();
    // Skip a predicate, `if (p0)` or `if (!cmp.eq(r7.new,#7))`.
    let t = match t.strip_prefix("if (") {
        Some(r) => {
            let mut depth = 1;
            let end = r
                .char_indices()
                .find(|&(_, c)| {
                    depth += (c == '(') as i32 - (c == ')') as i32;
                    depth == 0
                })
                .map_or(r.len(), |(i, _)| i + 1);
            r[end..].trim()
        }
        None => t,
    };
    let ident = |s: &str| -> String {
        s.trim_start_matches('!')
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    for op in [" += ", " -= ", " &= ", " |= ", " ^= ", " = "] {
        if let Some((lhs, rhs)) = t.split_once(op) {
            let suffix = op.trim().trim_end_matches('=');
            let suffix = if suffix.is_empty() {
                String::new()
            } else {
                format!("{suffix}=")
            };
            let r = rhs.trim();
            let name = if r.contains('(')
                && r.starts_with(|c: char| c.is_ascii_alphabetic() || c == '!')
            {
                ident(r)
            } else if lhs.contains('(') {
                ident(lhs)
            } else {
                "assign".into()
            };
            return format!("{name}{suffix}");
        }
    }
    t.split(|c: char| c.is_whitespace() || c == '(' || c == ':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Ghidra's conditional forms carry the predicate (`jump.if(P0)`,
/// `jump.if:t`).
fn hexagon(m: &str) -> String {
    let m = m.to_ascii_lowercase();
    m.split(".if").next().unwrap_or("").to_string()
}

// Hexagon: Ghidra prints `r0 = add(r1,#0)` as a transfer.
const HEXAGON: &[(&str, &str)] = &[("add", "assign")];

fn msp430(m: &str) -> String {
    let m = m.to_ascii_lowercase();
    m.strip_suffix(".w").map_or(m.clone(), str::to_string)
}

// eBPF: LLVM prints BPF as pseudo-C (`r0 += r1`, `if r1 > 3 goto`), Ghidra
// as mnemonics; this reads the mnemonic back out of LLVM's form.
fn ebpf(text: &str) -> String {
    let t = text.trim();
    let word = |s: &str| {
        s.split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    match word(t).as_str() {
        "exit" | "call" | "callx" => return word(t),
        "goto" | "gotol" => return "ja".into(),
        "if" => {
            let op = t.split_whitespace().nth(2).unwrap_or("");
            return match op {
                "==" => "jeq",
                "!=" => "jne",
                ">" => "jgt",
                ">=" => "jge",
                "<" => "jlt",
                "<=" => "jle",
                "s>" => "jsgt",
                "s>=" => "jsge",
                "s<" => "jslt",
                "s<=" => "jsle",
                "&" => "jset",
                _ => "j?",
            }
            .into();
        }
        _ => {}
    }
    let width = |s: &str| match () {
        _ if s.contains("u8") => "b",
        _ if s.contains("u16") => "h",
        _ if s.contains("u32") => "w",
        _ => "dw",
    };
    if t.starts_with("*(") {
        let src = t.rsplit('=').next().unwrap_or("").trim();
        let reg = src.starts_with('r') || src.starts_with('w');
        return format!("{}{}", if reg { "stx" } else { "st" }, width(t));
    }
    let mut it = t.split_whitespace();
    let (_, op, rhs) = (it.next(), it.next().unwrap_or(""), it.next().unwrap_or(""));
    if rhs.starts_with("*(") {
        return format!("ldx{}", width(t));
    }
    if t.ends_with(" ll") {
        return "lddw".into();
    }
    match op {
        "=" if rhs == "-r"
            || rhs.starts_with('-') && rhs.len() > 1 && rhs[1..].starts_with(['r', 'w']) =>
        {
            "neg"
        }
        "=" if ["be16", "be32", "be64"].contains(&rhs) => "be",
        "=" if ["le16", "le32", "le64", "bswap16", "bswap32", "bswap64"].contains(&rhs) => "le",
        "=" => "mov",
        "+=" => "add",
        "-=" => "sub",
        "*=" => "mul",
        "/=" => "div",
        "s/=" => "sdiv",
        "%=" => "mod",
        "s%=" => "smod",
        "|=" => "or",
        "&=" => "and",
        "^=" => "xor",
        "<<=" => "lsh",
        ">>=" => "rsh",
        "s>>=" => "arsh",
        _ => "?",
    }
    .into()
}

const NONE: &[(&str, &str)] = &[];

#[test]
fn sleigh_arm_le() {
    llvm("arm", "ARM:LE:32:v8", 1, ARM, arm, 57.0);
}

#[test]
fn sleigh_arm_be() {
    llvm("armeb", "ARM:BE:32:v8", 1, ARM, arm, 57.0);
}

#[test]
fn sleigh_thumb_le() {
    llvm("thumb", "ARM:LE:32:v8T", 1, ARM, arm, 68.0);
}

#[test]
fn sleigh_thumb_be() {
    llvm("thumbeb", "ARM:BE:32:v8T", 1, ARM, arm, 69.0);
}

#[test]
fn sleigh_riscv32() {
    llvm("rv32", "RISCV:LE:32:default", 1, RISCV, riscv, 32.0);
}

#[test]
fn sleigh_riscv64() {
    llvm("rv64", "RISCV:LE:64:default", 1, RISCV, riscv, 30.0);
}

#[test]
fn sleigh_ppc_be32() {
    llvm("ppc", "PowerPC:BE:32:default", 1, PPC, ppc, 6.0);
}

#[test]
fn sleigh_ppc_le32() {
    llvm("ppcle", "PowerPC:LE:32:default", 1, PPC, ppc, 6.0);
}

#[test]
fn sleigh_ppc_be64() {
    llvm("ppc64", "PowerPC:BE:64:A2ALT", 1, PPC, ppc, 7.0);
}

#[test]
fn sleigh_ppc_le64() {
    llvm("ppc64le", "PowerPC:LE:64:A2ALT", 1, PPC, ppc, 4.0);
}

#[test]
fn sleigh_sparc32() {
    llvm("sparc", "sparc:BE:32:default", 1, SPARC, sparc, 62.0);
}

#[test]
fn sleigh_sparc64() {
    llvm("sparcv9", "sparc:BE:64:default", 1, SPARC, sparc, 68.0);
}

#[test]
fn sleigh_avr() {
    llvm("avr", "avr8:LE:16:default", 1, AVR, lower, 57.0);
}

#[test]
fn sleigh_avr_extended() {
    llvm("avr6", "avr8:LE:16:extended", 1, AVR, lower, 57.0);
}

#[test]
fn sleigh_avr_xmega() {
    llvm("avrxmega", "avr8:LE:24:xmega", 1, AVR, lower, 57.0);
}

#[test]
fn sleigh_msp430() {
    llvm("msp430", "TI_MSP430:LE:16:default", 1, MSP430, msp430, 7.0);
}

#[test]
fn sleigh_msp430x() {
    llvm("msp430", "TI_MSP430X:LE:32:default", 1, MSP430, msp430, 7.0);
}

#[test]
fn sleigh_hexagon() {
    llvm_reading(
        "hexagon",
        "Hexagon:LE:32:default",
        1,
        HEXAGON,
        hexagon,
        hexagon_llvm,
        0.0,
    );
}

#[test]
fn sleigh_ebpf_le() {
    llvm_reading("bpfel", "eBPF:LE:64:default", 8, NONE, lower, ebpf, 1.0);
}

#[test]
fn sleigh_ebpf_be() {
    llvm_reading("bpfeb", "eBPF:BE:64:default", 8, NONE, lower, ebpf, 1.0);
}

#[test]
fn sleigh_loongarch32() {
    llvm("la32", "Loongarch:LE:32:ilp32d", 1, NONE, lower, 47.0);
}

#[test]
fn sleigh_loongarch64() {
    llvm("la64", "Loongarch:LE:64:lp64d", 1, NONE, lower, 46.0);
}

/// Functions, blocks and a listing from a fixture, as `repx funcs` sees it.
fn analyze(file: &str) -> repx_core::analysis::Analysis {
    let path = format!("{}/tests/fixtures/cpus/{file}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let image = repx_core::image::Image::load(&bytes).expect("an image");
    repx_core::analysis::Analysis::run(image)
}

const CORPUS: &[&str] = &[
    "add3", "loop_sum", "classify", "bits", "wide", "sdiv", "fmath", "fconv", "mem", "indirect",
    "recurse", "calls",
];

#[test]
fn sleigh_mips_functions_and_delay_slots() {
    let a = analyze("mips-O2.o");
    assert_eq!(a.image.arch(), repx_core::Arch::Mips);
    for name in CORPUS {
        let f = a.find(name).unwrap_or_else(|| panic!("no {name}"));
        assert!(!f.blocks.is_empty() && f.bad.is_none(), "{name}");
    }
    // `jr ra` keeps its delay slot in the same block.
    let f = a.find("add3").unwrap();
    let last = f.blocks.last().unwrap();
    let insns = a.insns(last);
    let n = insns.len();
    assert!(n >= 2, "{insns:?}");
    assert_eq!(insns[n - 2].to_string(), "jr ra");
    assert_eq!(last.end, insns[n - 1].next());
    // No lifter for MIPS yet: the decompiler says so, the emulator stops.
    let d = repx_core::decompile::decompile(&a, f);
    assert!(d.lines.is_empty() && d.notes[0].contains("not yet for this CPU"));
    let mut m = repx_core::emulate::Machine::call(&a.image, f.addr, &[1, 2, 3]);
    assert!(matches!(m.step(), repx_core::emulate::Stop::Unsupported(s) if s.contains("not yet")));
}

/// Every corpus function is found and decodes to its end.
fn all_found(a: &repx_core::analysis::Analysis) {
    for name in CORPUS {
        let f = a.find(name).unwrap_or_else(|| panic!("no {name}"));
        assert!(
            !f.blocks.is_empty() && f.bad.is_none(),
            "{name}: {:?}",
            f.bad
        );
    }
}

#[test]
fn sleigh_riscv_functions_are_found() {
    for (file, arch) in [
        ("rv64-O2.o", repx_core::Arch::RiscV64),
        ("rv32-O0.o", repx_core::Arch::RiscV32),
    ] {
        let a = analyze(file);
        assert_eq!(a.image.arch(), arch);
        all_found(&a);
        // A compressed `ret` ends the function.
        let f = a.find("add3").unwrap();
        let last = a.insns(f.blocks.last().unwrap()).pop().unwrap();
        assert_eq!(last.flow, repx_core::disasm::Flow::Return, "{last}");
    }
}

#[test]
fn sleigh_arm_images_pick_arm_or_thumb() {
    let a = analyze("arm-O2.o");
    assert_eq!(a.image.arch(), repx_core::Arch::Arm);
    all_found(&a);
    // Odd function symbols make the image Thumb, at even addresses.
    let t = analyze("thumb-O2.o");
    assert_eq!(t.image.arch(), repx_core::Arch::Thumb);
    all_found(&t);
    assert!(t.functions.keys().all(|a| a & 1 == 0));
    let tb = analyze("thumbeb-O0.o");
    assert_eq!(tb.image.arch(), repx_core::Arch::ThumbBe);
    all_found(&tb);
}
