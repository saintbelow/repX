//! Windows minidumps.
use super::Node;
pub fn is_minidump(_b: &[u8]) -> bool {
    false
}
pub fn structure(b: &[u8]) -> Node {
    Node::field("minidump", format!("{} bytes", b.len()))
}
