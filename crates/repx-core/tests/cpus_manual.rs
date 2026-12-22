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

/// Zilog, "Z80 CPU User Manual" (UM0080), the opcode tables: every
/// unprefixed opcode, all CB-prefixed bit and shift operations, the
/// documented ED instructions, and the IX/IY forms.
fn z80() -> Vec<(String, u8, String)> {
    let (mut t, _) = map(
        0,
        &[
            "NOP/1 LD/3 LD/1 INC/1 INC/1 DEC/1 LD/2 RLCA/1 EX/1 ADD/1 LD/1 DEC/1 INC/1 DEC/1 LD/2 RRCA/1",
            "DJNZ/2 LD/3 LD/1 INC/1 INC/1 DEC/1 LD/2 RLA/1 JR/2 ADD/1 LD/1 DEC/1 INC/1 DEC/1 LD/2 RRA/1",
            "JR/2 LD/3 LD/3 INC/1 INC/1 DEC/1 LD/2 DAA/1 JR/2 ADD/1 LD/3 DEC/1 INC/1 DEC/1 LD/2 CPL/1",
            "JR/2 LD/3 LD/3 INC/1 INC/1 DEC/1 LD/2 SCF/1 JR/2 ADD/1 LD/3 DEC/1 INC/1 DEC/1 LD/2 CCF/1",
            "LD/1*54 HALT/1 LD/1*9",
            "ADD/1*8 ADC/1*8 SUB/1*8 SBC/1*8 AND/1*8 XOR/1*8 OR/1*8 CP/1*8",
            "RET/1 POP/1 JP/3 JP/3 CALL/3 PUSH/1 ADD/2 RST/1 RET/1 RET/1 JP/3 -",
            "CALL/3 CALL/3 ADC/2 RST/1",
            "RET/1 POP/1 JP/3 OUT/2 CALL/3 PUSH/1 SUB/2 RST/1 RET/1 EXX/1 JP/3 IN/2 CALL/3 - SBC/2 RST/1",
            "RET/1 POP/1 JP/3 EX/1 CALL/3 PUSH/1 AND/2 RST/1 RET/1 JP/1 JP/3 EX/1 CALL/3 - XOR/2 RST/1",
            "RET/1 POP/1 JP/3 DI/1 CALL/3 PUSH/1 OR/2 RST/1 RET/1 LD/1 JP/3 EI/1 CALL/3 - CP/2 RST/1",
        ],
        "",
    );
    let shifts = ["RLC", "RRC", "RL", "RR", "SLA", "SRA", "SLL", "SRL"];
    for op in 0..=255u8 {
        let m = match op >> 6 {
            0 => shifts[(op >> 3) as usize & 7],
            1 => "BIT",
            2 => "RES",
            _ => "SET",
        };
        t.push((format!("cb{op:02x}"), 2, m.into()));
    }
    for (op, len, m) in [
        (0x40, 2, "IN"),
        (0x41, 2, "OUT"),
        (0x42, 2, "SBC"),
        (0x43, 4, "LD"),
        (0x44, 2, "NEG"),
        (0x45, 2, "RETN"),
        (0x46, 2, "IM"),
        (0x47, 2, "LD"),
        (0x48, 2, "IN"),
        (0x49, 2, "OUT"),
        (0x4a, 2, "ADC"),
        (0x4b, 4, "LD"),
        (0x4d, 2, "RETI"),
        (0x4f, 2, "LD"),
        (0x50, 2, "IN"),
        (0x51, 2, "OUT"),
        (0x52, 2, "SBC"),
        (0x53, 4, "LD"),
        (0x56, 2, "IM"),
        (0x57, 2, "LD"),
        (0x58, 2, "IN"),
        (0x59, 2, "OUT"),
        (0x5a, 2, "ADC"),
        (0x5b, 4, "LD"),
        (0x5e, 2, "IM"),
        (0x5f, 2, "LD"),
        (0x60, 2, "IN"),
        (0x61, 2, "OUT"),
        (0x62, 2, "SBC"),
        (0x63, 4, "LD"),
        (0x67, 2, "RRD"),
        (0x68, 2, "IN"),
        (0x69, 2, "OUT"),
        (0x6a, 2, "ADC"),
        (0x6b, 4, "LD"),
        (0x6f, 2, "RLD"),
        (0x72, 2, "SBC"),
        (0x73, 4, "LD"),
        (0x78, 2, "IN"),
        (0x79, 2, "OUT"),
        (0x7a, 2, "ADC"),
        (0x7b, 4, "LD"),
        (0xa0, 2, "LDI"),
        (0xa1, 2, "CPI"),
        (0xa2, 2, "INI"),
        (0xa3, 2, "OUTI"),
        (0xa8, 2, "LDD"),
        (0xa9, 2, "CPD"),
        (0xaa, 2, "IND"),
        (0xab, 2, "OUTD"),
        (0xb0, 2, "LDIR"),
        (0xb1, 2, "CPIR"),
        (0xb2, 2, "INIR"),
        (0xb3, 2, "OTIR"),
        (0xb8, 2, "LDDR"),
        (0xb9, 2, "CPDR"),
        (0xba, 2, "INDR"),
        (0xbb, 2, "OTDR"),
    ] {
        let mut h = format!("ed{op:02x}");
        if len == 4 {
            h.push_str("3412");
        }
        t.push((h, len, m.into()));
    }
    for x in ["dd", "fd"] {
        for (rest, len, m) in [
            ("21cdab", 4, "LD"),
            ("223412", 4, "LD"),
            ("2a3412", 4, "LD"),
            ("09", 2, "ADD"),
            ("23", 2, "INC"),
            ("2b", 2, "DEC"),
            ("3405", 3, "INC"),
            ("3505", 3, "DEC"),
            ("360507", 4, "LD"),
            ("4605", 3, "LD"),
            ("7005", 3, "LD"),
            ("7e05", 3, "LD"),
            ("8605", 3, "ADD"),
            ("9605", 3, "SUB"),
            ("be05", 3, "CP"),
            ("e1", 2, "POP"),
            ("e5", 2, "PUSH"),
            ("e9", 2, "JP"),
            ("f9", 2, "LD"),
            ("e3", 2, "EX"),
            ("cb0506", 4, "RLC"),
            ("cb053e", 4, "SRL"),
            ("cb0546", 4, "BIT"),
            ("cb0586", 4, "RES"),
            ("cb05fe", 4, "SET"),
        ] {
            t.push((format!("{x}{rest}"), len, m.into()));
        }
    }
    t
}

#[test]
fn sleigh_z80_opcode_map() {
    let t = z80();
    assert_eq!(t.len(), 252 + 256 + 58 + 50);
    // Undocumented ED opcodes outside the tables.
    check("z80:LE:16:default", &t, &["ed00", "ed3f", "ed80", "edff"]);
}

/// Zilog, "Z8018x Family MPU User Manual" (UM0050), chapter 6: the Z180's
/// additions to the Z80.
#[test]
fn sleigh_z180_additions() {
    let mut t = z80();
    // The Z180 traps the undocumented SLL.
    t.retain(|(h, _, _)| !(h.starts_with("cb3") && h.as_bytes()[3] < b'8'));
    for (h, len, m) in [
        ("ed4c", 2, "MLT"),
        ("ed5c", 2, "MLT"),
        ("ed6c", 2, "MLT"),
        ("ed7c", 2, "MLT"),
        ("ed04", 2, "TST"),
        ("ed0c", 2, "TST"),
        ("ed34", 2, "TST"),
        ("ed6412", 3, "TST"),
        ("ed7412", 3, "TSTIO"),
        ("ed76", 2, "SLP"),
        ("ed0012", 3, "IN0"),
        ("ed0112", 3, "OUT0"),
        ("ed83", 2, "OTIM"),
        ("ed93", 2, "OTIMR"),
        ("ed8b", 2, "OTDM"),
        ("ed9b", 2, "OTDMR"),
    ] {
        t.push((h.into(), len, m.into()));
    }
    check("z180:LE:16:default", &t, &[]);
}

/// Encodings as `hex length mnemonic` triples.
fn list(rows: &[(&str, u8, &str)]) -> Vec<(String, u8, String)> {
    rows.iter()
        .map(|(h, l, m)| (h.to_string(), *l, m.to_string()))
        .collect()
}

/// Renesas, "SH-4 Software Manual" (REJ09B0318), section 9 instruction
/// codes; the same for SH-1/SH-2 in "SH-1/SH-2/SH-DSP Software Manual"
/// (REJ09B0171), less what each lacks.
const SH_COMMON: &[(&str, u8, &str)] = &[
    ("0009", 2, "nop"),
    ("000b", 2, "rts"),
    ("6123", 2, "mov"),
    ("e17f", 2, "mov"),
    ("312c", 2, "add"),
    ("7104", 2, "add"),
    ("a010", 2, "bra"),
    ("b010", 2, "bsr"),
    ("8902", 2, "bt"),
    ("8b02", 2, "bf"),
    ("410b", 2, "jsr"),
    ("412b", 2, "jmp"),
    ("d102", 2, "mov.l"),
    ("9102", 2, "mov.w"),
    ("4f22", 2, "sts.l"),
    ("4f26", 2, "lds.l"),
    ("2108", 2, "tst"),
    ("c805", 2, "tst"),
    ("4100", 2, "shll"),
    ("4101", 2, "shlr"),
    ("4120", 2, "shal"),
    ("4121", 2, "shar"),
    ("4104", 2, "rotl"),
    ("4105", 2, "rotr"),
    ("3120", 2, "cmp/eq"),
    ("3123", 2, "cmp/ge"),
    ("3127", 2, "cmp/gt"),
    ("3126", 2, "cmp/hi"),
    ("0019", 2, "div0u"),
    ("2127", 2, "div0s"),
    ("3124", 2, "div1"),
    ("2129", 2, "and"),
    ("212b", 2, "or"),
    ("212a", 2, "xor"),
    ("6127", 2, "not"),
    ("612b", 2, "neg"),
    ("610c", 2, "extu.b"),
    ("610e", 2, "exts.b"),
    ("2122", 2, "mov.l"),
    ("6122", 2, "mov.l"),
    ("2126", 2, "mov.l"),
    ("6126", 2, "mov.l"),
    ("c300", 2, "trapa"),
    ("002b", 2, "rte"),
    ("0008", 2, "clrt"),
    ("0018", 2, "sett"),
    ("012a", 2, "sts"),
    ("0029", 2, "movt"),
];
/// SH-2 adds these to SH-1.
const SH2: &[(&str, u8, &str)] = &[
    ("4110", 2, "dt"),
    ("0127", 2, "mul.l"),
    ("0123", 2, "braf"),
    ("0103", 2, "bsrf"),
    ("312d", 2, "dmuls.l"),
    ("8d02", 2, "bt/s"),
    ("8f02", 2, "bf/s"),
];
/// SH-4's floating point.
const SH4: &[(&str, u8, &str)] = &[
    ("f12c", 2, "fmov"),
    ("f120", 2, "fadd"),
    ("f121", 2, "fsub"),
    ("f122", 2, "fmul"),
    ("f123", 2, "fdiv"),
    ("f124", 2, "fcmp/eq"),
    ("f12d", 2, "float"),
    ("f13d", 2, "ftrc"),
    ("f18d", 2, "fldi0"),
    ("f19d", 2, "fldi1"),
    ("f3fd", 2, "fschg"),
];

fn sh(parts: &[&[(&str, u8, &str)]], swap: bool) -> Vec<(String, u8, String)> {
    let mut t = Vec::new();
    for p in parts {
        for (h, l, m) in *p {
            // Little-endian SH stores each 16-bit word low byte first.
            let h = if swap {
                format!("{}{}", &h[2..4], &h[0..2])
            } else {
                h.to_string()
            };
            t.push((h, *l, m.to_string()));
        }
    }
    t
}

#[test]
fn sleigh_superh4_be() {
    check(
        "SuperH4:BE:32:default",
        &sh(&[SH_COMMON, SH2, SH4], false),
        &["ffff"],
    );
}

#[test]
fn sleigh_superh4_le() {
    check(
        "SuperH4:LE:32:default",
        &sh(&[SH_COMMON, SH2, SH4], true),
        &["ffff"],
    );
}

#[test]
fn sleigh_superh_sh2() {
    check(
        "SuperH:BE:32:SH-2",
        &sh(&[SH_COMMON, SH2], false),
        &["f12c"],
    );
}

#[test]
fn sleigh_superh_sh1() {
    // SH-1 has none of SH-2's additions.
    let undefined: Vec<&str> = SH2.iter().map(|x| x.0).collect();
    check("SuperH:BE:32:SH-1", &sh(&[SH_COMMON], false), &undefined);
}

/// Renesas, "SH-2A, SH2A-FPU Software Manual" (REJ09B0051), section 3: the
/// SH-2A's 32-bit instructions.
#[test]
fn sleigh_superh_sh2a() {
    let mut t = sh(&[SH_COMMON, SH2], false);
    t.extend(list(&[
        ("01001234", 4, "movi20"),
        ("01011234", 4, "movi20s"),
        ("4f4b", 2, "jsr/n"),
    ]));
    check("SuperH:BE:32:SH-2A", &t, &[]);
}

/// Motorola, "M68000 Family Programmer's Reference Manual" (M68000PM/AD
/// rev. 1), sections 4 and 8: encodings and their extension words. Bit
/// operations on a data register are long, which Ghidra spells out.
const M68000: &[(&str, u8, &str)] = &[
    ("4e71", 2, "nop"),
    ("4e75", 2, "rts"),
    ("4e73", 2, "rte"),
    ("7005", 2, "moveq"),
    ("2200", 2, "move.l"),
    ("30bc1234", 4, "move.w"),
    ("203900012345", 6, "move.l"),
    ("41f900001234", 6, "lea"),
    ("4eb900001234", 6, "jsr"),
    ("4ef900001234", 6, "jmp"),
    ("6002", 2, "bra.b"),
    ("60000010", 4, "bra.w"),
    ("6604", 2, "bne.b"),
    ("6700fffe", 4, "beq.w"),
    ("6104", 2, "bsr.b"),
    ("51c8fffe", 4, "dbf"),
    ("d081", 2, "add.l"),
    ("5280", 2, "addq.l"),
    ("0680000000ff", 6, "addi.l"),
    ("9081", 2, "sub.l"),
    ("c081", 2, "and.l"),
    ("8081", 2, "or.l"),
    ("b380", 2, "eor.l"),
    ("b041", 2, "cmp.w"),
    ("0c400005", 4, "cmpi.w"),
    ("4e560000", 4, "link.w"),
    ("4e5e", 2, "unlk"),
    ("48e7c0c0", 4, "movem.l"),
    ("4cdf0303", 4, "movem.l"),
    ("4280", 2, "clr.l"),
    ("4a40", 2, "tst.w"),
    ("4480", 2, "neg.l"),
    ("4680", 2, "not.l"),
    ("e388", 2, "lsl.l"),
    ("e288", 2, "lsr.l"),
    ("e080", 2, "asr.l"),
    ("e398", 2, "rol.l"),
    ("c0c1", 2, "mulu.w"),
    ("81c1", 2, "divs.w"),
    ("48c0", 2, "ext.l"),
    ("4840", 2, "swap"),
    ("4e40", 2, "trap"),
    ("c141", 2, "exg"),
    ("0800000e", 4, "btst.l"),
    ("08c00003", 4, "bset.l"),
    ("57c0", 2, "seq"),
    ("487a0004", 4, "pea"),
];
/// The 68020 and later add these.
const M68020: &[(&str, u8, &str)] = &[
    ("e9c00808", 4, "bfextu"),
    ("4c010800", 4, "muls.l"),
    ("2030000c", 4, "move.l"),
    ("49c0", 2, "extb.l"),
    ("4e7b0801", 4, "movec"),
];

fn m68k(parts: &[&[(&str, u8, &str)]]) -> Vec<(String, u8, String)> {
    parts.iter().flat_map(|p| list(p)).collect()
}

#[test]
fn sleigh_68040() {
    check("68000:BE:32:default", &m68k(&[M68000, M68020]), &[]);
}

#[test]
fn sleigh_68030() {
    let mut t = m68k(&[M68000, M68020]);
    // The 68030's on-chip MMU.
    t.extend(list(&[("f0104000", 4, "pmove.l")]));
    check("68000:BE:32:MC68030", &t, &[]);
}

#[test]
fn sleigh_68020() {
    check("68000:BE:32:MC68020", &m68k(&[M68000, M68020]), &[]);
}

/// Motorola, "CPU32 Reference Manual" (CPU32RM/AD), section 6: no bit
/// fields, plus table lookup and background mode.
#[test]
fn sleigh_cpu32() {
    let mut t = m68k(&[M68000]);
    t.extend(list(&[
        ("4c010800", 4, "muls.l"),
        ("4afa", 2, "bgnd"),
        ("f8000000", 4, "tblu.b"),
    ]));
    check("68000:BE:32:CPU32", &t, &["e9c00808"]);
}

/// Freescale, "ColdFire Family Programmer's Reference Manual" (CFPRM rev.
/// 3), section 4: ISA_B's MOV3Q and MVS beside the common 68000 forms.
#[test]
fn sleigh_coldfire() {
    check(
        "68000:BE:32:Coldfire",
        &list(&[
            ("4e71", 2, "nop"),
            ("4e75", 2, "rts"),
            ("7005", 2, "moveq"),
            ("2200", 2, "move.l"),
            ("41f900001234", 6, "lea"),
            ("4eb900001234", 6, "jsr"),
            ("6002", 2, "bra.b"),
            ("d081", 2, "add.l"),
            ("4e560000", 4, "link.w"),
            ("4280", 2, "clr.l"),
            // Ghidra's display writes this one `mvs.b:`.
            ("a140", 2, "mov3q"),
            ("7105", 2, "mvs.b:"),
        ]),
        &[],
    );
}

/// Tensilica, "Xtensa Instruction Set Architecture Reference Manual"
/// (PD-11-8016-005), chapter 6: core, windowed-register and code-density
/// instructions, 24-bit and 16-bit.
const XTENSA: &[(&str, u8, &str)] = &[
    ("364100", 3, "entry"),
    ("1df0", 2, "retw.n"),
    ("0df0", 2, "ret.n"),
    ("3df0", 2, "nop.n"),
    ("f02000", 3, "nop"),
    ("800000", 3, "ret"),
    ("900000", 3, "retw"),
    ("0c02", 2, "movi.n"),
    ("a2a07f", 3, "movi"),
    ("1b22", 2, "addi.n"),
    ("2a23", 2, "add.n"),
    ("e5ffff", 3, "call8"),
    ("060000", 3, "j"),
    ("168200", 3, "beqz"),
    ("210000", 3, "l32r"),
    ("c02000", 3, "memw"),
];

#[test]
fn sleigh_xtensa_le() {
    check("Xtensa:LE:32:default", &list(XTENSA), &[]);
    // CALL8 is relative to the word-aligned PC plus 4; J and BEQZ to PC+4.
    let l = Language::get("Xtensa:LE:32:default").unwrap();
    for (b, target) in [
        ([0xe5, 0xff, 0xff], 0x1000),
        ([0x06, 0x00, 0x00], 0x1004),
        ([0x16, 0x82, 0x00], 0x100c),
    ] {
        assert_eq!(
            l.decode(&b, 0x1000).unwrap().target,
            Some(target),
            "{b:02x?}"
        );
    }
}

/// Big-endian Xtensa mirrors the field layout (section 3.3): `op0` moves
/// to the top nibble of the first byte and the 2-bit `n` and `m` swap
/// places. These are the little-endian words above with their fields
/// placed that way.
#[test]
fn sleigh_xtensa_be() {
    check(
        "Xtensa:BE:32:default",
        &list(&[
            ("6c1004", 3, "entry"),
            ("d10f", 2, "retw.n"),
            ("d00f", 2, "ret.n"),
            ("d30f", 2, "nop.n"),
            ("0f0200", 3, "nop"),
            ("020000", 3, "ret"),
            ("060000", 3, "retw"),
        ]),
        &[],
    );
}

/// Linux, Documentation/networking/filter.rst, "BPF engine and instruction
/// set": classic BPF's eight-byte `code jt jf k` instructions. Ghidra
/// spells some differently (its LDI is the indirect `ld [x+k]`, RETW is
/// `ret #k`, LDXB_MSH is `ldxb 4*([k]&0xf)`). Its spec lacks `ret a`
/// (0x16) and the `#len` loads (0x80, 0x81), and prints 0x87 `txa` as
/// TAX, so those aren't listed.
#[test]
fn sleigh_classic_bpf() {
    let mut t = Vec::new();
    for (code, m) in [
        (0x00, "LD"),
        (0x20, "LD"),
        (0x28, "LDH"),
        (0x30, "LDB"),
        (0x40, "LDI"),
        (0x48, "LDIH"),
        (0x50, "LDIB"),
        (0x60, "LD"),
        (0x01, "LDX"),
        (0x61, "LDX"),
        (0xb1, "LDXB_MSH"),
        (0x02, "ST"),
        (0x03, "STX"),
        (0x04, "ADD"),
        (0x0c, "ADD"),
        (0x14, "SUB"),
        (0x1c, "SUB"),
        (0x24, "MUL"),
        (0x2c, "MUL"),
        (0x34, "DIV"),
        (0x3c, "DIV"),
        (0x94, "MOD"),
        (0x44, "OR"),
        (0x4c, "OR"),
        (0x54, "AND"),
        (0x5c, "AND"),
        (0xa4, "XOR"),
        (0x64, "LSH"),
        (0x6c, "LSH"),
        (0x74, "RSH"),
        (0x7c, "RSH"),
        (0x84, "NEG"),
        (0x05, "JA"),
        (0x15, "JEQ"),
        (0x25, "JGT"),
        (0x35, "JGE"),
        (0x45, "JSET"),
        (0x06, "RETW"),
        (0x07, "TAX"),
    ] {
        t.push((format!("{code:02x}00000005000000"), 8, m.to_string()));
    }
    check("BPF:LE:32:default", &t, &[]);
    // `jeq #0x800, jt 0, jf 1` branches past the next instruction.
    let l = Language::get("BPF:LE:32:default").unwrap();
    let i = l.decode(&[0x15, 0, 0, 1, 0, 8, 0, 0], 0x1000).unwrap();
    assert_eq!(
        (i.flow, i.target),
        (repx_core::disasm::Flow::Branch, Some(0x1010))
    );
}
