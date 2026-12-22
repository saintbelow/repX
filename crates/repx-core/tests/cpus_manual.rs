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
