//! cpio archives: the "new" ASCII form (`070701`) that Linux initramfs and
//! RPM payloads use, the same with checksums (`070702`), the portable ASCII
//! form (`070707`, POSIX odc) and the old binary form in either byte order.
//!
//! Ghidra 12.0.3's ghidra.file.formats.cpio.CpioFileSystem (Apache-2.0; see
//! third_party/ghidra/NOTICE) lists every entry and opens regular files,
//! reading through Apache Commons Compress. This is written from the cpio(5)
//! description of the formats instead, and does the same: regular files are
//! members, and hard links that share one copy of the data all open it.

use super::mode_text;
use crate::container::Member;
use crate::structure::{date, Node};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Form {
    New,
    Crc,
    Odc,
    BinLe,
    BinBe,
}

/// One header as read.
#[derive(Clone, Debug)]
struct Entry {
    at: usize,
    head: usize,
    form: Form,
    ino: u64,
    dev: u64,
    mode: u32,
    uid: u64,
    gid: u64,
    nlink: u64,
    mtime: u64,
    check: u32,
    name: String,
    data: usize,
    size: usize,
}

const TRAILER: &str = "TRAILER!!!";

pub fn is_cpio(b: &[u8]) -> bool {
    form(b, 0).is_some()
}

fn form(b: &[u8], at: usize) -> Option<Form> {
    let m = b.get(at..at.checked_add(6)?)?;
    match m {
        b"070701" => Some(Form::New),
        b"070702" => Some(Form::Crc),
        b"070707" => Some(Form::Odc),
        [0xc7, 0x71, ..] => Some(Form::BinLe),
        [0x71, 0xc7, ..] => Some(Form::BinBe),
        _ => None,
    }
}

/// A number written in `n` ASCII digits of `radix`.
fn ascii(b: &[u8], at: usize, n: usize, radix: u32) -> Option<u64> {
    let s = std::str::from_utf8(b.get(at..at.checked_add(n)?)?).ok()?;
    u64::from_str_radix(s, radix).ok()
}

fn read(b: &[u8], at: usize) -> Option<Entry> {
    let f = form(b, at)?;
    let (head, ino, dev, mode, uid, gid, nlink, mtime, size, namesize, check);
    match f {
        Form::New | Form::Crc => {
            let h = |i: usize| ascii(b, at + 6 + 8 * i, 8, 16);
            head = 110;
            ino = h(0)?;
            mode = h(1)? as u32;
            uid = h(2)?;
            gid = h(3)?;
            nlink = h(4)?;
            mtime = h(5)?;
            size = h(6)?;
            dev = h(7)? << 32 | h(8)?;
            namesize = h(11)?;
            check = h(12)? as u32;
        }
        Form::Odc => {
            let o = |off: usize, n: usize| ascii(b, at + off, n, 8);
            head = 76;
            dev = o(6, 6)?;
            ino = o(12, 6)?;
            mode = o(18, 6)? as u32;
            uid = o(24, 6)?;
            gid = o(30, 6)?;
            nlink = o(36, 6)?;
            mtime = o(48, 11)?;
            namesize = o(59, 6)?;
            size = o(65, 11)?;
            check = 0;
        }
        Form::BinLe | Form::BinBe => {
            let h = |i: usize| -> Option<u64> {
                let x = b.get(at + 2 * i..at + 2 * i + 2)?;
                Some(u64::from(if f == Form::BinLe {
                    u16::from_le_bytes([x[0], x[1]])
                } else {
                    u16::from_be_bytes([x[0], x[1]])
                }))
            };
            head = 26;
            dev = h(1)?;
            ino = h(2)?;
            mode = h(3)? as u32;
            uid = h(4)?;
            gid = h(5)?;
            nlink = h(6)?;
            // Four-byte values are written high half first.
            mtime = h(8)? << 16 | h(9)?;
            namesize = h(10)?;
            size = h(11)? << 16 | h(12)?;
            check = 0;
        }
    }
    let namesize = usize::try_from(namesize).ok()?;
    let name_at = at + head;
    let raw = b.get(name_at..name_at.checked_add(namesize)?)?;
    let name = String::from_utf8_lossy(raw.split(|&c| c == 0).next().unwrap_or(&[])).into_owned();
    // New forms pad the header and name, and the data, to four bytes; the
    // binary form to two; odc not at all.
    let align = |x: usize| match f {
        Form::New | Form::Crc => x.checked_add(3).map(|v| v & !3),
        Form::BinLe | Form::BinBe => x.checked_add(1).map(|v| v & !1),
        Form::Odc => Some(x),
    };
    let data = align(name_at + namesize)?;
    Some(Entry {
        at,
        head,
        form: f,
        ino,
        dev,
        mode,
        uid,
        gid,
        nlink,
        mtime,
        check,
        name,
        data,
        size: usize::try_from(size).ok()?,
    })
}

/// Every header up to the trailer, and whether the archive ended properly.
fn entries(b: &[u8]) -> (Vec<Entry>, Option<String>) {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        if out.len() >= super::MAX_FILES {
            return (out, Some("too many entries".into()));
        }
        let Some(e) = read(b, at) else {
            let why = if at >= b.len() {
                "the archive ends without its trailer"
            } else {
                "a header is damaged or cut short"
            };
            return (out, Some(why.into()));
        };
        if e.name == TRAILER {
            return (out, None);
        }
        let Some(end) = e.data.checked_add(e.size) else {
            return (out, Some("an entry's size is impossible".into()));
        };
        let next = match e.form {
            Form::New | Form::Crc => end.checked_add(3).map(|v| v & !3),
            Form::BinLe | Form::BinBe => end.checked_add(1).map(|v| v & !1),
            Form::Odc => Some(end),
        };
        out.push(e);
        match next {
            Some(n) if n > at => at = n,
            _ => return (out, Some("an entry's size is impossible".into())),
        }
    }
}

fn is_file(e: &Entry) -> bool {
    e.mode & 0o170000 == 0o100000
}

/// The regular files. In the new forms a file with several hard links has
/// its data once, with the last link; every link opens it.
pub fn members(b: &[u8]) -> Result<Vec<Member>, String> {
    let (list, problem) = entries(b);
    if list.is_empty() {
        if let Some(p) = problem {
            return Err(format!("not a cpio archive repX can read: {p}"));
        }
    }
    let mut out = Vec::new();
    for e in list.iter().filter(|e| is_file(e)) {
        let (mut data, mut size) = (e.data, e.size);
        if size == 0 && e.nlink > 1 {
            if let Some(d) = list
                .iter()
                .find(|d| d.ino == e.ino && d.dev == e.dev && d.size > 0 && is_file(d))
            {
                (data, size) = (d.data, d.size);
            }
        }
        out.push(Member::plain(e.name.clone(), data, size));
    }
    Ok(out)
}

/// The headers: the form, and each entry's mode, owner and time.
pub fn structure(b: &[u8]) -> Node {
    let (list, problem) = entries(b);
    let form = match list.first().map(|e| e.form).or_else(|| form(b, 0)) {
        Some(Form::New) => "new ASCII (070701)",
        Some(Form::Crc) => "new ASCII with checksums (070702)",
        Some(Form::Odc) => "portable ASCII (070707)",
        Some(Form::BinLe) => "old binary, little-endian",
        Some(Form::BinBe) => "old binary, big-endian",
        None => "unknown",
    };
    let mut root = Node::field("cpio", form);
    let mut all = Node::field("Entries", list.len().to_string());
    let mut bad_sums = 0;
    for e in list.iter().take(crate::structure::MAX_ITEMS) {
        let mut n = Node::field(
            e.name.clone(),
            format!(
                "{} {} bytes, uid {} gid {}",
                mode_text(e.mode),
                e.size,
                e.uid,
                e.gid
            ),
        )
        .at(e.at, e.data.saturating_add(e.size) - e.at);
        n.add("Inode", e.ino.to_string());
        n.add("Links", e.nlink.to_string());
        n.add("Modified", date(e.mtime));
        n.push(Node::field("Header", format!("{} bytes", e.head)).at(e.at, e.head));
        if e.form == Form::Crc && is_file(e) {
            let sum = b
                .get(e.data..e.data.saturating_add(e.size))
                .map(|d| d.iter().fold(0u32, |a, &x| a.wrapping_add(x.into())));
            match sum {
                Some(s) if s == e.check => n.add("Checksum", format!("0x{s:08x} (matches)")),
                Some(s) => {
                    bad_sums += 1;
                    n.warn(
                        "Checksum",
                        format!("0x{:08x}, but the data sums to 0x{s:08x}", e.check),
                    )
                }
                None => n.warn("Data", "runs past the end of the file"),
            }
        }
        all.push(n);
    }
    all.capped(list.len());
    root.push(all);
    if bad_sums > 0 {
        root.warn("Checksums", format!("{bad_sums} don't match"));
    }
    if let Some(p) = problem {
        root.warn("Problem", p);
    }
    root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odd_sizes_and_lying_headers_are_safe() {
        let mut b = b"070701".to_vec();
        b.extend(b"FFFFFFFF".repeat(13));
        assert!(members(&b).is_err());
        assert!(structure(&b).any_warn());
        assert!(members(b"07070").is_err());
    }
}
