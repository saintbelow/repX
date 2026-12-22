//! Decompressors: xz and LZMA, 7z, bzip2 and Zstandard.
use crate::container::{Kind, Member};
use crate::structure::Node;

pub fn detect(_b: &[u8]) -> Option<Kind> {
    None
}

pub fn members(_b: &[u8], _k: Kind) -> Result<Vec<Member>, String> {
    Err("not yet".into())
}

pub fn extract(_b: &[u8], _m: &Member) -> Result<Vec<u8>, String> {
    Err("not yet".into())
}

pub fn header_structure(_b: &[u8]) -> Option<Node> {
    None
}
