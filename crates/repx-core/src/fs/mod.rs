//! File systems and the other containers Ghidra's FileFormats module opens
//! that repX didn't: cpio, ISO 9660, Android sparse and boot images, and
//! more as they are ported. Each is reached through [`crate::container`],
//! so `repx members`, `repx extract`, `outer!inner` paths and the File
//! structure panel work for all of them alike.
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats package (Apache-2.0); see
//! third_party/ghidra/NOTICE. Each file names the Ghidra files it follows.
//!
//! Every reader takes untrusted bytes: reads are bounds-checked, counts,
//! depths and sizes are capped, and directory trees are walked with a set of
//! what has been seen, so a loop in a hostile image ends.

pub mod android;
pub mod apple;
pub mod bplist;
pub mod cart;
pub mod cpio;
pub mod cramfs;
pub mod dtb;
pub mod ext4;
pub mod iso9660;
pub mod squashfs;
pub mod xar;

use crate::container::{Kind, Member, Packing, MAX_OUTPUT};
use crate::structure::Node;

/// The most members any one file system lists.
pub(crate) const MAX_FILES: usize = 1_000_000;
/// The deepest directory any walk descends into.
pub(crate) const MAX_DEPTH: usize = 128;

/// Which of these containers `b` is.
pub fn detect(b: &[u8]) -> Option<Kind> {
    if cpio::is_cpio(b) {
        Some(Kind::Cpio)
    } else if android::is_sparse(b) {
        Some(Kind::AndroidSparse)
    } else if crate::structure::android::is_boot_image(b) {
        Some(Kind::AndroidBoot)
    } else if android::is_vendor_boot(b) {
        Some(Kind::AndroidVendorBoot)
    } else if squashfs::is_squashfs(b) {
        Some(Kind::SquashFs)
    } else if iso9660::is_iso(b) {
        Some(Kind::Iso9660)
    } else if ext4::is_ext(b) {
        Some(Kind::Ext)
    } else if cramfs::is_cramfs(b) {
        Some(Kind::Cramfs)
    } else if apple::is_img4(b) {
        Some(Kind::Img4)
    } else if apple::is_img3(b) {
        Some(Kind::Img3)
    } else if apple::is_8900(b) {
        Some(Kind::Apple8900)
    } else if apple::is_ibootim(b) {
        Some(Kind::IBootIm)
    } else if xar::is_xar(b) {
        Some(Kind::Xar)
    } else if cart::is_cart(b) {
        Some(Kind::Cart)
    } else if dtb::is_table(b) {
        Some(Kind::DtTable)
    } else {
        None
    }
}

/// What to call a kind of container, for `repx id` and the structure view.
pub fn name(k: Kind) -> &'static str {
    match k {
        Kind::Cpio => "cpio archive",
        Kind::Iso9660 => "ISO 9660 image",
        Kind::AndroidSparse => "Android sparse image",
        Kind::AndroidBoot => "Android boot image",
        Kind::AndroidVendorBoot => "Android vendor boot image",
        Kind::SquashFs => "SquashFS image",
        Kind::Ext => "ext2/3/4 image",
        Kind::Cramfs => "cramfs image",
        Kind::Lz4 => "LZ4 frame",
        Kind::Lz4Legacy => "LZ4 legacy stream",
        Kind::Lzop => "lzop file",
        Kind::CompLzss => "LZSS (complzss)",
        Kind::Img4 => "Image4 payload",
        Kind::Img3 => "img3 file",
        Kind::Apple8900 => "Apple 8900 file",
        Kind::IBootIm => "iBoot image",
        Kind::Xar => "xar archive",
        Kind::Cart => "CaRT file",
        Kind::Lzfse => "LZFSE stream",
        Kind::DtTable => "Android DT table image",
        _ => "archive",
    }
}

/// List the members of one.
pub fn members(b: &[u8], k: Kind) -> Result<Vec<Member>, String> {
    match k {
        Kind::Cpio => cpio::members(b),
        Kind::Iso9660 => iso9660::members(b),
        Kind::AndroidSparse => android::sparse_members(b),
        Kind::AndroidBoot => Ok(android::boot_members(b)),
        Kind::AndroidVendorBoot => Ok(android::vendor_boot_members(b)),
        Kind::SquashFs => squashfs::members(b),
        Kind::Ext => ext4::members(b),
        Kind::Cramfs => cramfs::members(b),
        Kind::Img4 => apple::img4_members(b),
        Kind::Img3 => Ok(apple::img3_members(b)),
        Kind::Apple8900 => Ok(apple::apple8900_members(b)),
        Kind::IBootIm => apple::ibootim_members(b),
        Kind::Xar => xar::members(b),
        Kind::Cart => cart::members(b),
        Kind::DtTable => Ok(dtb::table_members(b)),
        _ => Err("repX can't open this kind of container".into()),
    }
}

/// Unpack a member whose bytes aren't simply stored.
pub fn extract(b: &[u8], m: &Member) -> Result<Vec<u8>, String> {
    let Packing::Fs(handle) = m.packing else {
        return Err(format!("{} can't be unpacked", m.name));
    };
    match detect(b) {
        Some(Kind::AndroidSparse) => android::unsparse(b, MAX_OUTPUT),
        Some(Kind::SquashFs) => squashfs::extract(b, handle),
        Some(Kind::Ext) => ext4::extract(b, handle),
        Some(Kind::Cramfs) => cramfs::extract(b, handle),
        Some(Kind::Apple8900) => apple::apple8900_decrypt(b),
        Some(Kind::IBootIm) => apple::ibootim_extract(b),
        Some(Kind::Xar) => xar::extract(b, handle),
        Some(Kind::Cart) => cart::extract(b),
        _ => Err(format!("{} can't be unpacked", m.name)),
    }
}

/// A container's own headers, for the structure view.
pub fn header_structure(b: &[u8]) -> Option<Node> {
    Some(match detect(b)? {
        Kind::Cpio => cpio::structure(b),
        Kind::Iso9660 => iso9660::structure(b),
        Kind::AndroidSparse => android::sparse_structure(b),
        Kind::AndroidVendorBoot => android::vendor_boot_structure(b),
        Kind::SquashFs => squashfs::structure(b),
        Kind::Ext => ext4::structure(b),
        Kind::Cramfs => cramfs::structure(b),
        Kind::Img4 => apple::img4_structure(b),
        Kind::Img3 => apple::img3_structure(b),
        Kind::Apple8900 => apple::apple8900_structure(b),
        Kind::IBootIm => apple::ibootim_structure(b),
        Kind::Xar => xar::structure(b),
        Kind::Cart => cart::structure(b),
        Kind::DtTable => dtb::table_structure(b),
        _ => return None,
    })
}

/// What a file that holds no members but has a structure here is: a
/// device tree or a binary property list.
pub fn kind_of(b: &[u8]) -> Option<&'static str> {
    if dtb::is_fdt(b) {
        Some("device tree blob")
    } else if bplist::is_bplist(b) {
        Some("binary property list")
    } else {
        None
    }
}

/// The structure of such a file.
pub fn structure_of(b: &[u8]) -> Option<Node> {
    if dtb::is_fdt(b) {
        Some(dtb::structure(b))
    } else if bplist::is_bplist(b) {
        Some(bplist::structure(b))
    } else {
        None
    }
}

/// A member made from a handle its reader resolves when extracting.
pub(crate) fn handled(name: String, size: u64, handle: u64) -> Member {
    let mut m = Member::plain(name, 0, 0);
    m.size = size;
    m.packing = Packing::Fs(handle);
    m
}

/// zlib: a two-byte header, then DEFLATE (the Adler-32 after it isn't
/// checked: DEFLATE's own structure catches damage first).
pub fn zlib(b: &[u8], max: usize) -> Result<Vec<u8>, String> {
    let (cmf, flg) = match b {
        [c, f, ..] => (*c, *f),
        _ => return Err("zlib stream cut short".into()),
    };
    if cmf & 15 != 8 || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 || flg & 0x20 != 0 {
        return Err("not a zlib stream".into());
    }
    let out = crate::container::inflate(&b[2..], max)?;
    Ok(out)
}

/// A path's parts joined, as the members list names them.
pub(crate) fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// A name from a directory entry that can't climb out of its directory or
/// hide in an empty path: `.`, `..` and slashes are not names.
pub(crate) fn safe_name(raw: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(raw);
    let s = s.trim_end_matches('\0');
    if s.is_empty() || s == "." || s == ".." || s.contains('/') {
        None
    } else {
        Some(s.to_string())
    }
}

/// Unix permissions and file type, as `ls -l` shows them.
pub fn mode_text(mode: u32) -> String {
    let kind = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let mut s = String::from(kind);
    for shift in [6, 3, 0] {
        let p = mode >> shift & 7;
        s.push(if p & 4 != 0 { 'r' } else { '-' });
        s.push(if p & 2 != 0 { 'w' } else { '-' });
        s.push(if p & 1 != 0 { 'x' } else { '-' });
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_climb_out() {
        assert_eq!(safe_name(b"a.txt").as_deref(), Some("a.txt"));
        for bad in [&b".."[..], b".", b"", b"a/b", b"\0"] {
            assert_eq!(safe_name(bad), None, "{bad:?}");
        }
        assert_eq!(mode_text(0o100644), "-rw-r--r--");
        assert_eq!(mode_text(0o040755), "drwxr-xr-x");
        assert_eq!(mode_text(0o120777), "lrwxrwxrwx");
    }

    #[test]
    fn zlib_header_is_checked() {
        let z = crate::structure::png::zlib_stored(b"abc");
        assert_eq!(zlib(&z, 10).unwrap(), b"abc");
        assert!(zlib(&z[1..], 10).is_err());
        assert!(zlib(b"x", 10).is_err());
    }
}
