//! ELF.
use super::Node;
pub fn structure(b: &[u8]) -> Node {
    Node::field("ELF", format!("{} bytes", b.len()))
}
