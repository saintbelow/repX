//! Ported from Ghidra 12.0.3's emulateutil.cc and emulateutil.hh
//! (`EmulateSnippet`) (Apache-2.0; see third_party/ghidra/NOTICE).
//!
//! A p-code snippet: a short run of operations that only writes
//! temporaries, reads memory from the load image, and branches only within
//! itself. Ghidra evaluates executable p-code (the compiler specification's
//! `<pcode>` injections, jump-table assists) this way. Values are 64-bit,
//! as Ghidra's `uintb`, and each result is kept as the C++ computes it.
//!
//! (emulateutil.cc's other class, `EmulatePcodeOp`, runs the decompiler's
//! own p-code graph; it belongs with the decompiler's port.)

use super::behavior::{self, kind, Kind};
use super::memstate::{construct, LoadImage};
use crate::pcode::{Op, Opcode, SpaceKind, Spaces, CONST};
use std::collections::BTreeMap;

/// Operations a snippet may run at most, so a loop can't hang.
pub const MAX_STEPS: u64 = 1 << 20;

/// `EmulateSnippet::checkForLegalCode`: only relative branches, writes only
/// to temporaries, no reads of registers, and none of the operations below.
pub fn legal(ops: &[Op], spaces: &Spaces) -> bool {
    use Opcode::*;
    let processor = |s| {
        spaces
            .get(s)
            .is_some_and(|x| x.kind == SpaceKind::Processor)
    };
    let temp = |v: &crate::pcode::Varnode| {
        spaces
            .get(v.space)
            .is_some_and(|s| s.kind == SpaceKind::Unique)
    };
    ops.iter().all(|op| {
        !matches!(
            op.code,
            BranchInd
                | Call
                | CallInd
                | CallOther
                | Store
                | SegmentOp
                | CPoolRef
                | New
                | MultiEqual
                | Indirect
        ) && (op.code != Branch || op.ins.first().is_some_and(|v| v.space == CONST))
            && op.out.iter().all(temp)
            && !op.ins.iter().any(|v| processor(v.space))
    })
}

/// Run a snippet; the temporaries it wrote, by offset.
pub fn run(
    ops: &[Op],
    spaces: &Spaces,
    image: &dyn LoadImage,
) -> Result<BTreeMap<u64, u64>, String> {
    let mut temps: BTreeMap<u64, u64> = BTreeMap::new();
    let unique = |s| spaces.get(s).is_some_and(|x| x.kind == SpaceKind::Unique);
    // getLoadImageValue: up to 8 bytes in the space's order.
    let load = |space, off: u64, size: u32| {
        let n = (size as usize).min(8);
        let mut b = [0u8; 8];
        image.load(off, &mut b[..n]);
        let big = spaces.get(space).is_some_and(|s| s.big_endian);
        construct(&b[..n], big)
    };
    let value = |temps: &BTreeMap<u64, u64>, v: &crate::pcode::Varnode| -> Result<u64, String> {
        if v.space == CONST {
            Ok(v.offset)
        } else if unique(v.space) {
            temps
                .get(&v.offset)
                .copied()
                .ok_or_else(|| "Read before write in snippet emulation".to_string())
        } else {
            Ok(load(v.space, v.offset, v.size))
        }
    };
    let mut pos = 0usize;
    let mut steps = 0u64;
    while pos < ops.len() {
        steps += 1;
        if steps > MAX_STEPS {
            return Err("snippet ran too long".into());
        }
        let op = &ops[pos];
        let illegal = || format!("Illegal p-code operation in snippet: {}", op.code);
        let input = |k: usize| {
            op.ins
                .get(k)
                .ok_or_else(|| format!("{} needs input {k}", op.code))
        };
        let out = |temps: &mut BTreeMap<u64, u64>, v: u64| -> Result<(), String> {
            let o = op
                .out
                .ok_or_else(|| format!("{} needs an output", op.code))?;
            temps.insert(o.offset, v);
            Ok(())
        };
        let mut next = pos + 1;
        match op.code {
            Opcode::Load => {
                let space = input(0)?.offset as u16;
                let off = value(&temps, input(1)?)?;
                let ws = spaces.get(space).map_or(1, |s| s.word_size.max(1) as u64);
                let size = op.out.map_or(0, |o| o.size);
                let v = load(space, off.wrapping_mul(ws), size);
                out(&mut temps, v)?;
            }
            Opcode::Branch | Opcode::CBranch => {
                let take = op.code == Opcode::Branch || value(&temps, input(1)?)? != 0;
                if take {
                    let dest = input(0)?;
                    if dest.space != CONST {
                        return Err("Tried to emulate absolute branch in snippet code".into());
                    }
                    let to = pos as i64 + dest.offset as i32 as i64;
                    if to < 0 || to as usize > ops.len() {
                        return Err("Relative branch out of bounds in snippet code".into());
                    }
                    next = to as usize;
                }
            }
            c if kind(c) == Kind::Unary => {
                let a = input(0)?;
                let size = op.out.map_or(0, |o| o.size) as usize;
                let v = behavior::evaluate_unary(c, size, a.size as usize, value(&temps, a)?)
                    .map_err(|e| e.to_string())?;
                out(&mut temps, v)?;
            }
            c if kind(c) == Kind::Binary => {
                let (a, b) = (input(0)?, input(1)?);
                let size = op.out.map_or(0, |o| o.size) as usize;
                let v = behavior::evaluate_binary(
                    c,
                    size,
                    a.size as usize,
                    value(&temps, a)?,
                    value(&temps, b)?,
                )
                .map_err(|e| e.to_string())?;
                out(&mut temps, v)?;
            }
            _ => return Err(illegal()),
        }
        pos = next;
    }
    Ok(temps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcode::{Space, Varnode};

    struct Img;
    impl LoadImage for Img {
        fn load(&self, addr: u64, buf: &mut [u8]) {
            for (k, b) in buf.iter_mut().enumerate() {
                *b = addr.wrapping_add(k as u64) as u8;
            }
        }
    }

    #[test]
    fn snippets_run_as_emulatesnippet_does() {
        let mut sp = Spaces::new(false);
        let ram = sp.add(Space {
            name: "ram".into(),
            kind: SpaceKind::Processor,
            addr_size: 8,
            word_size: 1,
            big_endian: false,
        });
        let reg = sp.add(Space {
            name: "register".into(),
            kind: SpaceKind::Processor,
            addr_size: 4,
            word_size: 1,
            big_endian: false,
        });
        let t = |o| Varnode {
            space: crate::pcode::UNIQUE,
            offset: o,
            size: 8,
        };
        let k = |v| Varnode::constant(v, 8);
        let op = |code, out, ins| Op { code, out, ins };
        // t0 = 0; t8 = 4; loop: t0 += t8; t8 -= 1; if t8 != 0 goto loop.
        let ops = vec![
            op(Opcode::Copy, Some(t(0)), vec![k(0)]),
            op(Opcode::Copy, Some(t(8)), vec![k(4)]),
            op(Opcode::IntAdd, Some(t(0)), vec![t(0), t(8)]),
            op(Opcode::IntSub, Some(t(8)), vec![t(8), k(1)]),
            op(Opcode::IntNotEqual, Some(t(0x10)), vec![t(8), k(0)]),
            op(
                Opcode::CBranch,
                None,
                vec![Varnode::constant((-3i64) as u64, 4), t(0x10)],
            ),
            // A word read from the image: bytes 0x10..0x14 at 0x10.
            op(
                Opcode::Load,
                Some(Varnode { size: 4, ..t(0x18) }),
                vec![k(ram as u64), k(0x10)],
            ),
        ];
        assert!(legal(&ops, &sp));
        let r = run(&ops, &sp, &Img).unwrap();
        assert_eq!(r[&0], 4 + 3 + 2 + 1);
        assert_eq!(r[&0x18], 0x1312_1110);
        // Reading a temporary before writing it, and illegal code.
        let bad = vec![op(Opcode::Copy, Some(t(0)), vec![t(8)])];
        assert!(run(&bad, &sp, &Img).unwrap_err().contains("before write"));
        let r8 = Varnode {
            space: reg,
            offset: 0,
            size: 8,
        };
        assert!(!legal(&[op(Opcode::Copy, Some(r8), vec![k(1)])], &sp));
        assert!(!legal(&[op(Opcode::Copy, Some(t(0)), vec![r8])], &sp));
        assert!(!legal(
            &[op(
                Opcode::Branch,
                None,
                vec![Varnode {
                    space: ram,
                    offset: 0,
                    size: 8
                }]
            )],
            &sp
        ));
        assert!(run(
            &[op(Opcode::Store, None, vec![k(2), k(0), k(0)])],
            &sp,
            &Img
        )
        .is_err());
        assert!(run(
            &[op(Opcode::Branch, None, vec![Varnode::constant(9, 4)])],
            &sp,
            &Img
        )
        .is_err());
        // A loop that never ends is stopped.
        let spin = vec![op(Opcode::Branch, None, vec![Varnode::constant(0, 4)])];
        assert!(run(&spin, &sp, &Img).is_err());
    }
}
