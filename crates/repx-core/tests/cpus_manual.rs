//! SLEIGH decoders for CPUs LLVM can't disassemble, checked against the
//! opcode tables in their processor manuals: every listed encoding must
//! decode with the manual's length and mnemonic, and listed undefined
//! encodings must not decode.

use repx_core::sleigh::Language;

/// Decode `hex` at 0x1000 and compare length and mnemonic.
fn expect(lang: &Language, hex: &str, len: u8, mnemonic: &str) -> Result<(), String> {
    let b: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    // Pad so a too-long decode shows up as a wrong length, not `None`.
    let mut padded = b.clone();
    padded.extend([0u8; 8]);
    match lang.decode(&padded, 0x1000) {
        Some(i) if i.len == len && i.mnemonic.eq_ignore_ascii_case(mnemonic) => Ok(()),
        Some(i) => Err(format!("{hex}: want {mnemonic}/{len}, got `{i}`/{}", i.len)),
        None => Err(format!("{hex}: want {mnemonic}/{len}, got nothing")),
    }
}

fn check(id: &str, table: &[(String, u8, String)], undefined: &[&str]) {
    let lang = Language::get(id).unwrap();
    let mut bad: Vec<String> = table
        .iter()
        .filter_map(|(h, l, m)| expect(&lang, h, *l, m).err())
        .collect();
    for h in undefined {
        let b: Vec<u8> = (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect();
        if let Some(i) = lang.decode(&b, 0x1000) {
            bad.push(format!("{h}: undefined, but decoded as `{i}`"));
        }
    }
    assert!(
        bad.is_empty(),
        "{id}: {} of {} wrong:\n{}",
        bad.len(),
        table.len(),
        bad.join("\n")
    );
}

/// Rows of `MNEMONIC/LEN` cells, `*N` repeating a cell, `-` for an
/// undefined opcode, expanded over consecutive one-byte opcodes from
/// `first`, each followed by `tail` operand bytes.
fn map(first: u8, rows: &[&str], prefix: &str) -> (Vec<(String, u8, String)>, Vec<String>) {
    let (mut t, mut undef) = (Vec::new(), Vec::new());
    let mut op = first as u32;
    for row in rows {
        for cell in row.split_whitespace() {
            let (cell, n) = match cell.split_once('*') {
                Some((c, n)) => (c, n.parse().unwrap()),
                None => (cell, 1),
            };
            for _ in 0..n {
                let h = format!("{prefix}{op:02x}");
                if cell == "-" {
                    undef.push(h);
                } else {
                    let (m, l) = cell.rsplit_once('/').unwrap();
                    let mut h = h;
                    let have = h.len() / 2;
                    for k in have..l.parse::<usize>().unwrap() {
                        h.push_str(&format!("{:02x}", 0x11 * (k as u8 + 1)));
                    }
                    t.push((h, l.parse().unwrap(), m.to_string()));
                }
                op += 1;
            }
        }
    }
    (t, undef)
}

/// Intel, "MCS-51 Microcontroller Family User's Manual" (272383-002),
/// Table 10 "Instruction Opcodes in Hexadecimal Order". 0xA5 is reserved.
const MCS51: &[&str] = &[
    "NOP/1 AJMP/2 LJMP/3 RR/1 INC/1 INC/2 INC/1*2 INC/1*8",
    "JBC/3 ACALL/2 LCALL/3 RRC/1 DEC/1 DEC/2 DEC/1*2 DEC/1*8",
    "JB/3 AJMP/2 RET/1 RL/1 ADD/2 ADD/2 ADD/1*2 ADD/1*8",
    "JNB/3 ACALL/2 RETI/1 RLC/1 ADDC/2 ADDC/2 ADDC/1*2 ADDC/1*8",
    "JC/2 AJMP/2 ORL/2 ORL/3 ORL/2 ORL/2 ORL/1*2 ORL/1*8",
    "JNC/2 ACALL/2 ANL/2 ANL/3 ANL/2 ANL/2 ANL/1*2 ANL/1*8",
    "JZ/2 AJMP/2 XRL/2 XRL/3 XRL/2 XRL/2 XRL/1*2 XRL/1*8",
    "JNZ/2 ACALL/2 ORL/2 JMP/1 MOV/2 MOV/3 MOV/2*2 MOV/2*8",
    "SJMP/2 AJMP/2 ANL/2 MOVC/1 DIV/1 MOV/3 MOV/2*2 MOV/2*8",
    "MOV/3 ACALL/2 MOV/2 MOVC/1 SUBB/2 SUBB/2 SUBB/1*2 SUBB/1*8",
    "ORL/2 AJMP/2 MOV/2 INC/1 MUL/1 - MOV/2*2 MOV/2*8",
    "ANL/2 ACALL/2 CPL/2 CPL/1 CJNE/3 CJNE/3 CJNE/3*2 CJNE/3*8",
    "PUSH/2 AJMP/2 CLR/2 CLR/1 SWAP/1 XCH/2 XCH/1*2 XCH/1*8",
    "POP/2 ACALL/2 SETB/2 SETB/1 DA/1 DJNZ/3 XCHD/1*2 DJNZ/2*8",
    "MOVX/1 AJMP/2 MOVX/1*2 CLR/1 MOV/2 MOV/1*2 MOV/1*8",
    "MOVX/1 ACALL/2 MOVX/1*2 CPL/1 MOV/2 MOV/1*2 MOV/1*8",
];

#[test]
fn sleigh_8051_opcode_map() {
    let (t, u) = map(0, MCS51, "");
    assert_eq!(t.len(), 255);
    check(
        "8051:BE:16:default",
        &t,
        &u.iter().map(String::as_str).collect::<Vec<_>>(),
    );
}

/// Dallas, "DS80C390 Dual CAN High-Speed Microprocessor User's Guide",
/// section 8 (24-bit contiguous addressing): AJMP and ACALL take three
/// bytes, LJMP, LCALL and MOV DPTR,#data24 four; the rest is the 8051's.
#[test]
fn sleigh_80390_flat_mode() {
    let (mut t, _) = map(0, MCS51, "");
    for (h, l, _) in &mut t {
        let op = u8::from_str_radix(&h[..2], 16).unwrap();
        let wider = match op {
            o if o & 0x1f == 0x01 || o & 0x1f == 0x11 => 3,
            0x02 | 0x12 | 0x90 => 4,
            _ => continue,
        };
        while h.len() / 2 < wider {
            h.push_str("44");
        }
        *l = wider as u8;
    }
    check("80390:BE:24:default", &t, &[]);
}

/// Intel, "8XC251SA/SB/SP/SQ Embedded Microcontroller User's Manual",
/// chapter 5: in binary mode every 8051 opcode keeps its meaning and 0xA5
/// escapes to the new instructions.
#[test]
fn sleigh_80251_binary_mode() {
    let (t, _) = map(0, MCS51, "");
    check("80251:BE:24:default", &t, &[]);
}

/// Opcodes with one encoding per addressing mode of the 6502's groups.
fn group(t: &mut Vec<(String, u8, String)>, m: &str, ops: &[(u8, u8)]) {
    for &(op, len) in ops {
        let mut h = format!("{op:02x}");
        for k in 1..len {
            h.push_str(&format!("{:02x}", 0x10 + k));
        }
        t.push((h, len, m.to_string()));
    }
}

/// MOS Technology, "MCS6500 Microcomputer Family Programming Manual"
/// (1976), Appendix B: the 151 opcodes, by mnemonic and addressing mode.
fn mos6502() -> Vec<(String, u8, String)> {
    let mut t = Vec::new();
    // imm, zp, zp,X, abs, abs,X, abs,Y, (zp,X), (zp),Y
    let alu = |b: u8| -> Vec<(u8, u8)> {
        vec![
            (b + 8, 2),
            (b + 4, 2),
            (b + 0x14, 2),
            (b + 0xc, 3),
            (b + 0x1c, 3),
            (b + 0x18, 3),
            (b, 2),
            (b + 0x10, 2),
        ]
    };
    for (m, b) in [
        ("ORA", 0x01),
        ("AND", 0x21),
        ("EOR", 0x41),
        ("ADC", 0x61),
        ("LDA", 0xa1),
        ("CMP", 0xc1),
        ("SBC", 0xe1),
    ] {
        group(&mut t, m, &alu(b));
    }
    group(
        &mut t,
        "STA",
        &[
            (0x85, 2),
            (0x95, 2),
            (0x8d, 3),
            (0x9d, 3),
            (0x99, 3),
            (0x81, 2),
            (0x91, 2),
        ],
    );
    // accumulator, zp, zp,X, abs, abs,X
    for (m, b) in [("ASL", 0x06), ("ROL", 0x26), ("LSR", 0x46), ("ROR", 0x66)] {
        group(
            &mut t,
            m,
            &[(b + 4, 1), (b, 2), (b + 0x10, 2), (b + 8, 3), (b + 0x18, 3)],
        );
    }
    group(&mut t, "DEC", &[(0xc6, 2), (0xd6, 2), (0xce, 3), (0xde, 3)]);
    group(&mut t, "INC", &[(0xe6, 2), (0xf6, 2), (0xee, 3), (0xfe, 3)]);
    group(
        &mut t,
        "LDX",
        &[(0xa2, 2), (0xa6, 2), (0xb6, 2), (0xae, 3), (0xbe, 3)],
    );
    group(
        &mut t,
        "LDY",
        &[(0xa0, 2), (0xa4, 2), (0xb4, 2), (0xac, 3), (0xbc, 3)],
    );
    group(&mut t, "STX", &[(0x86, 2), (0x96, 2), (0x8e, 3)]);
    group(&mut t, "STY", &[(0x84, 2), (0x94, 2), (0x8c, 3)]);
    group(&mut t, "CPX", &[(0xe0, 2), (0xe4, 2), (0xec, 3)]);
    group(&mut t, "CPY", &[(0xc0, 2), (0xc4, 2), (0xcc, 3)]);
    group(&mut t, "BIT", &[(0x24, 2), (0x2c, 3)]);
    group(&mut t, "JMP", &[(0x4c, 3), (0x6c, 3)]);
    group(&mut t, "JSR", &[(0x20, 3)]);
    for (m, op) in [
        ("BPL", 0x10),
        ("BMI", 0x30),
        ("BVC", 0x50),
        ("BVS", 0x70),
        ("BCC", 0x90),
        ("BCS", 0xb0),
        ("BNE", 0xd0),
        ("BEQ", 0xf0),
    ] {
        group(&mut t, m, &[(op, 2)]);
    }
    for (m, op) in [
        ("BRK", 0x00),
        ("PHP", 0x08),
        ("CLC", 0x18),
        ("PLP", 0x28),
        ("SEC", 0x38),
        ("RTI", 0x40),
        ("PHA", 0x48),
        ("CLI", 0x58),
        ("RTS", 0x60),
        ("PLA", 0x68),
        ("SEI", 0x78),
        ("DEY", 0x88),
        ("TXA", 0x8a),
        ("TYA", 0x98),
        ("TXS", 0x9a),
        ("TAY", 0xa8),
        ("TAX", 0xaa),
        ("CLV", 0xb8),
        ("TSX", 0xba),
        ("INY", 0xc8),
        ("DEX", 0xca),
        ("CLD", 0xd8),
        ("INX", 0xe8),
        ("NOP", 0xea),
        ("SED", 0xf8),
    ] {
        group(&mut t, m, &[(op, 1)]);
    }
    t
}

#[test]
fn sleigh_6502_opcode_map() {
    let t = mos6502();
    assert_eq!(t.len(), 151);
    // Every other opcode is undefined on the NMOS 6502. Ghidra's spec also
    // accepts 0x89 as `STA #imm` (its STA shares the ALU group's operand
    // table), which the manual doesn't list; that one is left out.
    let defined: Vec<u8> = t
        .iter()
        .map(|x| u8::from_str_radix(&x.0[..2], 16).unwrap())
        .collect();
    let undefined: Vec<String> = (0..=255u8)
        .filter(|o| !defined.contains(o) && *o != 0x89)
        .map(|o| format!("{o:02x}1234"))
        .collect();
    check(
        "6502:LE:16:default",
        &t,
        &undefined.iter().map(String::as_str).collect::<Vec<_>>(),
    );
}

/// Western Design Center, "W65C02S Microprocessor Data Sheet", tables 6-4
/// and 6-5: what the 65C02 adds to the 6502, with Rockwell's bit
/// instructions. (Ghidra's 65C02 spec has no WAI or STP, so they aren't
/// listed.)
#[test]
fn sleigh_65c02_additions() {
    let mut t = mos6502();
    group(&mut t, "BRA", &[(0x80, 2)]);
    for (m, op) in [
        ("PHY", 0x5a),
        ("PLY", 0x7a),
        ("PHX", 0xda),
        ("PLX", 0xfa),
        ("INC", 0x1a),
        ("DEC", 0x3a),
    ] {
        group(&mut t, m, &[(op, 1)]);
    }
    group(&mut t, "STZ", &[(0x64, 2), (0x74, 2), (0x9c, 3), (0x9e, 3)]);
    group(&mut t, "TSB", &[(0x04, 2), (0x0c, 3)]);
    group(&mut t, "TRB", &[(0x14, 2), (0x1c, 3)]);
    group(&mut t, "BIT", &[(0x89, 2), (0x34, 2), (0x3c, 3)]);
    group(&mut t, "JMP", &[(0x7c, 3)]);
    for (m, op) in [
        ("ORA", 0x12),
        ("AND", 0x32),
        ("EOR", 0x52),
        ("ADC", 0x72),
        ("STA", 0x92),
        ("LDA", 0xb2),
        ("CMP", 0xd2),
        ("SBC", 0xf2),
    ] {
        group(&mut t, m, &[(op, 2)]);
    }
    for b in 0..8u8 {
        group(&mut t, "RMB", &[(0x07 + b * 0x10, 2)]);
        group(&mut t, "SMB", &[(0x87 + b * 0x10, 2)]);
        group(&mut t, "BBR", &[(0x0f + b * 0x10, 3)]);
        group(&mut t, "BBS", &[(0x8f + b * 0x10, 3)]);
    }
    // 0x89 is `BIT #imm` here, not the NMOS spec's `STA #imm`.
    check("65C02:LE:16:default", &t, &[]);
}
