//! The SLEIGH engine: every embedded language loads, survives random bytes,
//! round-trips through its binary form, and decodes known instructions with
//! the right text and control flow.

use repx_core::disasm::Flow;
use repx_core::sleigh::{codec, languages, Language};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn sleigh_every_language_loads() {
    assert!(languages().len() >= 40, "{} languages", languages().len());
    for (i, d) in languages().iter().enumerate() {
        let l = Language::by_index(i).unwrap_or_else(|| panic!("{} doesn't load", d.id));
        let sla = l.sla();
        assert!(
            !sla.ctors.is_empty() && !sla.tables[sla.root as usize].patterns.is_empty(),
            "{}",
            d.id
        );
    }
}

#[test]
fn sleigh_tables_round_trip() {
    for (i, d) in languages().iter().enumerate() {
        let sla = Language::by_index(i).unwrap().sla();
        let bytes = codec::encode(sla);
        assert_eq!(codec::decode(&bytes).as_ref(), Some(sla), "{}", d.id);
        // Damaged tables are refused, never a panic.
        for cut in [1, bytes.len() / 3, bytes.len() - 1] {
            assert!(
                codec::decode(&bytes[..cut]).is_none(),
                "{} cut at {cut}",
                d.id
            );
        }
    }
}

/// Random bytes at random addresses: decoding never panics, and an accepted
/// instruction never claims more bytes than it was given.
#[test]
fn sleigh_random_bytes_never_panic() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    for (i, d) in languages().iter().enumerate() {
        let l = Language::by_index(i).unwrap();
        let word = l.word();
        let mut accepted = 0;
        for n in 0..4000 {
            let mut buf = [0u8; 24];
            for b in buf.iter_mut() {
                *b = r.next() as u8;
            }
            let len = 1 + (r.next() % 24) as usize;
            let addr = (r.next() % 0x1_0000_0000) & !(word - 1);
            // Mostly the default context, sometimes a random one.
            let ctx = if n % 4 == 0 {
                let mut c = l.default_context();
                for b in c.0.iter_mut().take(8) {
                    *b ^= r.next() as u8;
                }
                c
            } else {
                l.default_context()
            };
            if let Some((insn, _)) = l.decode_in(&buf[..len], addr, ctx) {
                assert!(
                    (insn.len as usize) <= len && insn.len > 0,
                    "{}: {insn}",
                    d.id
                );
                assert_eq!(insn.addr, addr);
                let _ = insn.to_string();
                accepted += 1;
            }
        }
        // Real decoders accept a good share of random words; Ghidra's DATA
        // languages, for data alone, have next to no instructions.
        assert!(
            accepted > 0 || d.id.starts_with("DATA:"),
            "{} accepted nothing",
            d.id
        );
    }
}

fn dec(id: &str, bytes: &[u8], addr: u64) -> repx_core::disasm::Insn {
    Language::get(id)
        .unwrap()
        .decode(bytes, addr)
        .unwrap_or_else(|| panic!("{id}: {bytes:02x?} didn't decode"))
}

#[test]
fn sleigh_text_and_flow_follow_the_pcode() {
    // MIPS: return, conditional branch with its target, call, plain op.
    let i = dec("MIPS:BE:32:default", &[0x03, 0xe0, 0x00, 0x08], 0x1000);
    assert_eq!((i.to_string().as_str(), i.flow), ("jr ra", Flow::Return));
    let i = dec("MIPS:BE:32:default", &[0x10, 0x20, 0x00, 0x05], 0x1000);
    assert_eq!(i.to_string(), "beq at, zero, 0x1018");
    assert_eq!((i.flow, i.target), (Flow::Branch, Some(0x1018)));
    // `jal` keeps the top four bits of the delay slot's address.
    let i = dec("MIPS:BE:32:default", &[0x0c, 0x00, 0x04, 0x00], 0x1040_0000);
    assert_eq!((i.flow, i.target), (Flow::Call, Some(0x1000_1000)));
    let i = dec("MIPS:LE:32:default", &[0x21, 0x10, 0x24, 0x00], 0);
    assert_eq!(
        (i.to_string().as_str(), i.flow, i.len),
        ("addu v0, at, a0", Flow::Next, 4)
    );

    // ARM: a call, a return, and a conditional return that falls through.
    let i = dec("ARM:LE:32:v8", &[0xfe, 0xff, 0xff, 0xeb], 0x8000);
    assert_eq!(
        (i.mnemonic.as_ref(), i.flow, i.target),
        ("bl", Flow::Call, Some(0x8000))
    );
    let i = dec("ARM:LE:32:v8", &[0x1e, 0xff, 0x2f, 0xe1], 0);
    assert_eq!((i.to_string().as_str(), i.flow), ("bx lr", Flow::Return));
    let i = dec("ARM:LE:32:v8", &[0x1e, 0xff, 0x2f, 0x01], 0);
    assert_eq!((i.to_string().as_str(), i.flow), ("bxeq lr", Flow::Branch));
    // The same bytes are a Thumb `bx lr` plus more in Thumb mode.
    let i = dec("ARM:LE:32:v8T", &[0x70, 0x47], 0x100);
    assert_eq!(
        (i.to_string().as_str(), i.len, i.flow),
        ("bx lr", 2, Flow::Return)
    );
    // Context switches the mode within one language.
    let arm = Language::get("ARM:LE:32:v8").unwrap();
    let thumb = arm.with(arm.default_context(), "TMode", 1);
    let (i, _) = arm.decode_in(&[0x70, 0x47, 0, 0], 0x100, thumb).unwrap();
    assert_eq!(i.len, 2);

    // RISC-V compressed and full-size; a 32-bit jump with its target.
    let i = dec("RISCV:LE:64:default", &[0x82, 0x80], 0);
    assert_eq!((i.len, i.flow), (2, Flow::Return));
    let i = dec("RISCV:LE:64:default", &[0xef, 0x00, 0x00, 0x01], 0x1000);
    assert_eq!((i.flow, i.target), (Flow::Call, Some(0x1010)));

    // Truncated input is refused.
    assert!(Language::get("MIPS:BE:32:default")
        .unwrap()
        .decode(&[0x03, 0xe0], 0)
        .is_none());
}

#[test]
fn sleigh_addresses_wrap_at_the_code_space() {
    // Xtensa `l32r` reaches back from the start of a 32-bit space; Ghidra's
    // listing wraps the address, and so does repX.
    let i = dec("Xtensa:LE:32:default", &[0x21, 0x00, 0x00], 0x1000);
    assert_eq!(i.to_string(), "l32r a2, 0xfffc1000");
    assert_eq!(i.data_ref(), Some(0xfffc_1000));
}

#[test]
fn sleigh_word_addressed_targets_are_bytes() {
    // AVR `rjmp .+4` at 0x100: Ghidra prints the word address, the target
    // repX keeps is the byte address.
    let i = dec("avr8:LE:16:default", &[0x02, 0xc0], 0x100);
    assert_eq!(i.flow, Flow::Jump);
    assert_eq!(i.target, Some(0x106));
}
