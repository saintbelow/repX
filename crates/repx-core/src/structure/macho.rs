//! Mach-O.
use super::Node;
pub fn structure(b: &[u8]) -> Node {
    Node::field("Mach-O", format!("{} bytes", b.len()))
}
pub fn fat_structure(b: &[u8]) -> Node {
    Node::field("universal Mach-O", format!("{} bytes", b.len()))
}
