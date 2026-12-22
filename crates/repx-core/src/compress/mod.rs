//! The containers [`crate::container`] reads beyond ar, ZIP, gzip and tar:
//! the dyld shared cache, and the compressed streams and archives whose
//! decompressors live here.

use crate::container::{Kind, Member, Packing};
use crate::structure::Node;

/// Which of these containers `b` is.
pub fn detect(b: &[u8]) -> Option<Kind> {
    if crate::structure::dyld_cache::is_cache(b) {
        return Some(Kind::DyldCache);
    }
    None
}

/// List the members of one.
pub fn members(b: &[u8], k: Kind) -> Result<Vec<Member>, String> {
    match k {
        Kind::DyldCache => Ok(crate::structure::dyld_cache::images(b)
            .into_iter()
            .enumerate()
            .map(|(i, (path, _, at))| {
                let mut m = Member::plain(path, at.unwrap_or(0), 0);
                m.size = at.map_or(0, |h| crate::structure::dyld_cache::image_size(b, h));
                m.packing = Packing::DyldImage(i);
                m
            })
            .collect()),
        _ => Err("repX can't open this kind of container yet".into()),
    }
}

/// Unpack one member.
pub fn extract(b: &[u8], m: &Member) -> Result<Vec<u8>, String> {
    match m.packing {
        Packing::DyldImage(i) => crate::structure::dyld_cache::extract(b, i),
        _ => Err(format!("{} can't be unpacked", m.name)),
    }
}

/// A container's own headers, for the structure view.
pub fn header_structure(_b: &[u8]) -> Option<Node> {
    None
}
