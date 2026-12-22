//! x86 instructions in AT&T syntax, as GNU tools print them and x64dbg can:
//! sources before destinations, `%` before registers, `$` before
//! immediates, memory as `disp(base,index,scale)`, and a size suffix where no
//! register gives the size. Mnemonics otherwise keep their Intel names.
//! AArch64 has one syntax, so it is left as it is.

use repx_core::disasm::{Flow, Insn, Mem, Operand, RegClass, Syntax};

fn signed(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("0x{v:x}")
    }
}

fn mem(m: &Mem) -> String {
    let mut s = String::new();
    if let Some(seg) = m.segment {
        s.push_str(&format!("%{seg}:"));
    }
    if m.base.is_none() && m.index.is_none() {
        let a = m.addr.unwrap_or(m.disp as u64);
        s.push_str(&format!("0x{a:x}"));
        return s;
    }
    if m.disp != 0 {
        s.push_str(&signed(m.disp));
    }
    s.push('(');
    if let Some(b) = m.base {
        s.push_str(&format!("%{b}"));
    }
    if let Some((r, scale)) = m.index {
        s.push_str(&format!(",%{r},{scale}"));
    }
    s.push(')');
    s
}

fn suffix(size: u8) -> &'static str {
    match size {
        1 => "b",
        2 => "w",
        4 => "l",
        8 => "q",
        10 => "t",
        _ => "",
    }
}

/// The mnemonic and operands of an instruction in AT&T syntax.
pub fn format(i: &Insn) -> (String, String) {
    if i.syntax != Syntax::Intel {
        let s = i.to_string();
        let (m, o) = s.split_once(' ').unwrap_or((&s, ""));
        return (m.to_string(), o.to_string());
    }
    let indirect = matches!(i.flow, Flow::Call | Flow::Jump)
        && !matches!(i.ops.first(), Some(Operand::Target(_)) | None);
    let ops: Vec<String> = i
        .ops
        .iter()
        .rev()
        .map(|o| match o {
            Operand::Reg(r) => format!("%{r}"),
            Operand::Mem(m) => mem(m),
            Operand::Imm(v) => format!("${}", signed(*v)),
            Operand::Target(t) => format!("0x{t:x}"),
            Operand::Far(s, o) => format!("$0x{s:x},$0x{o:x}"),
            o => o.to_string(),
        })
        .collect();
    let gp = i.ops.iter().any(|o| {
        matches!(o, Operand::Reg(r) if matches!(r.class, RegClass::Gp8 | RegClass::Gp8High | RegClass::Gp16 | RegClass::Gp32 | RegClass::Gp64 | RegClass::Segment))
    });
    let size = i.ops.iter().find_map(|o| match o {
        Operand::Mem(m) if m.size != 0 => Some(m.size),
        _ => None,
    });
    let mut m = i.mnemonic.to_string();
    if let (false, Some(s), false) = (
        gp,
        size,
        matches!(i.flow, Flow::Call | Flow::Jump | Flow::Branch),
    ) {
        m.push_str(suffix(s));
    }
    if !i.prefix.is_empty() {
        m = format!("{} {m}", i.prefix);
    }
    let mut ops = ops.join(",");
    if indirect {
        ops = format!("*{ops}");
    }
    (m, ops)
}

#[cfg(test)]
mod tests {
    use super::*;
    use repx_core::{disasm::decode, Arch};

    fn att(bytes: &[u8]) -> String {
        let i = decode(Arch::X86_64, bytes, 0x1000).unwrap();
        let (m, o) = format(&i);
        format!("{m} {o}").trim().to_string()
    }

    #[test]
    fn att_syntax_reads_as_gnu_tools_print_it() {
        assert_eq!(att(&[0x48, 0x89, 0xe5]), "mov %rsp,%rbp");
        assert_eq!(att(&[0x83, 0x7f, 0x04, 0x03]), "cmpl $0x3,0x4(%rdi)");
        assert_eq!(att(&[0x8b, 0x07]), "mov (%rdi),%eax");
        assert_eq!(
            att(&[0x48, 0x8b, 0x44, 0x8b, 0x10]),
            "mov 0x10(%rbx,%rcx,4),%rax"
        );
        assert_eq!(att(&[0x48, 0x83, 0xec, 0x20]), "sub $0x20,%rsp");
        assert_eq!(att(&[0xff, 0xd0]), "call *%rax");
        assert_eq!(att(&[0xe8, 0x00, 0x00, 0x00, 0x00]), "call 0x1005");
        assert_eq!(att(&[0xc3]), "ret");
        // AArch64 is left as it is.
        let i = decode(Arch::AArch64, &[0xc0, 0x03, 0x5f, 0xd6], 0).unwrap();
        assert_eq!(format(&i).0, "ret");
    }
}
