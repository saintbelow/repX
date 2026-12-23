//! Android boot images, header versions 0 to 4: where the kernel, ramdisk,
//! second stage, recovery DTBO and DTB are, the command line, the OS version
//! and patch level, and what each part holds.

use super::{cstr, le32, le64, printable, Node};

pub fn is_boot_image(b: &[u8]) -> bool {
    b.starts_with(b"ANDROID!")
}

/// "14.0.0, patch level 2024-05".
fn os_version(v: u32) -> String {
    if v == 0 {
        return "not set".into();
    }
    let (a, b, c) = (v >> 25, v >> 18 & 0x7f, v >> 11 & 0x7f);
    let (y, m) = (2000 + (v >> 4 & 0x7f), v & 15);
    format!("{a}.{b}.{c}, patch level {y}-{m:02}")
}

fn part(b: &[u8], name: &str, off: usize, size: usize) -> Node {
    let mut n = Node::field(name, format!("{size} bytes")).at(off, size);
    match b.get(off..off.saturating_add(size)) {
        Some(d) if size > 0 => {
            let what = super::kind(d).unwrap_or(if d.starts_with(&[0xd0, 0x0d, 0xfe, 0xed]) {
                "device tree blob"
            } else {
                "data"
            });
            n.add("Holds", what.to_string());
        }
        Some(_) => {}
        None => n.warn("Data", "runs past the end of the file"),
    }
    n
}

/// The structure of a boot image.
pub fn structure(b: &[u8]) -> Node {
    let g = |o: usize| le32(b, o).unwrap_or(0);
    let version = g(40);
    let mut root =
        Node::field("Android boot image", format!("header version {version}")).at(0, b.len());
    let mut h = Node::new("Header");
    if version >= 3 {
        let (ks, rs, osv, hsize) = (g(8) as usize, g(12) as usize, g(16), g(20) as usize);
        h = h.at(0, hsize);
        h.add_at("Kernel size", ks.to_string(), 8, 4);
        h.add_at("Ramdisk size", rs.to_string(), 12, 4);
        h.add_at("OS version", os_version(osv), 16, 4);
        h.add_at("Header size", hsize.to_string(), 20, 4);
        let cmd = cstr(b, 44, 1536).unwrap_or_default();
        h.add_at("Command line", printable(&cmd), 44, 1536);
        if version >= 4 {
            h.add_at("Signature size", g(1580).to_string(), 1580, 4);
        }
        root.push(h);
        for (name, off, size) in parts(b) {
            root.push(part(b, name, off, size));
        }
        return root;
    }
    let page = g(36) as usize;
    let (ks, rs, ss) = (g(8) as usize, g(16) as usize, g(24) as usize);
    h = h.at(0, if version >= 1 { g(1644) as usize } else { 1632 });
    h.add_at(
        "Kernel",
        format!("{ks} bytes, loaded at 0x{:x}", g(12)),
        8,
        8,
    );
    h.add_at(
        "Ramdisk",
        format!("{rs} bytes, loaded at 0x{:x}", g(20)),
        16,
        8,
    );
    h.add_at(
        "Second stage",
        format!("{ss} bytes, loaded at 0x{:x}", g(28)),
        24,
        8,
    );
    h.add_at("Tags at", format!("0x{:x}", g(32)), 32, 4);
    h.add_at("Page size", page.to_string(), 36, 4);
    h.add_at("OS version", os_version(g(44)), 44, 4);
    let name = cstr(b, 48, 16).unwrap_or_default();
    h.add_at("Board", printable(&name), 48, 16);
    let mut cmd = cstr(b, 64, 512).unwrap_or_default();
    let extra = cstr(b, 608, 1024).unwrap_or_default();
    if !extra.is_empty() {
        cmd.push_str(&extra);
    }
    h.add_at("Command line", printable(&cmd), 64, 512);
    let id: String = (0..8).map(|k| format!("{:08x}", g(576 + 4 * k))).collect();
    h.add_at("ID", id, 576, 32);
    if version >= 1 {
        h.add_at(
            "Recovery DTBO",
            format!("{} bytes at 0x{:x}", g(1632), le64(b, 1636).unwrap_or(0)),
            1632,
            12,
        );
        h.add_at("Header size", g(1644).to_string(), 1644, 4);
    }
    if version >= 2 {
        h.add_at(
            "DTB",
            format!(
                "{} bytes, loaded at 0x{:x}",
                g(1648),
                le64(b, 1652).unwrap_or(0)
            ),
            1648,
            12,
        );
    }
    root.push(h);
    if page == 0 || page > 1 << 20 || !page.is_power_of_two() {
        root.warn("Page size", format!("{page} isn't one a bootloader reads"));
        return root;
    }
    for (name, off, size) in parts(b) {
        root.push(part(b, name, off, size));
    }
    root
}

/// Where each part is: its name, offset and size. Kernel and ramdisk are
/// always listed; the others when they are present. Empty for a page size
/// no bootloader reads.
pub fn parts(b: &[u8]) -> Vec<(&'static str, usize, usize)> {
    let g = |o: usize| le32(b, o).unwrap_or(0) as usize;
    let align = |x: usize, p: usize| x.saturating_add(p - 1) / p * p;
    let version = g(40);
    let mut out = Vec::new();
    if version >= 3 {
        let (ks, rs, page) = (g(8), g(12), 4096);
        let k = align(g(20), page);
        out.push(("Kernel", k, ks));
        let r = align(k.saturating_add(ks), page);
        out.push(("Ramdisk", r, rs));
        if version >= 4 && g(1580) > 0 {
            out.push(("Boot signature", align(r.saturating_add(rs), page), g(1580)));
        }
        return out;
    }
    let page = g(36);
    if page == 0 || page > 1 << 20 || !page.is_power_of_two() {
        return out;
    }
    let (ks, rs, ss) = (g(8), g(16), g(24));
    out.push(("Kernel", page, ks));
    let r = align(page.saturating_add(ks), page);
    out.push(("Ramdisk", r, rs));
    let s = align(r.saturating_add(rs), page);
    if ss > 0 {
        out.push(("Second stage", s, ss));
    }
    let mut next = align(s.saturating_add(ss), page);
    if version >= 1 && g(1632) > 0 {
        out.push(("Recovery DTBO", next, g(1632)));
        next = align(next.saturating_add(g(1632)), page);
    }
    if version >= 2 && g(1648) > 0 {
        out.push(("DTB", next, g(1648)));
    }
    out
}
