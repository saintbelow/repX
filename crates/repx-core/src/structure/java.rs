//! Java class files.
use super::Node;
pub fn structure(b: &[u8]) -> Node {
    Node::field("Java class", format!("{} bytes", b.len()))
}
