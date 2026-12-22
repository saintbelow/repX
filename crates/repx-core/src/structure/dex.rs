//! Android DEX.
use super::Node;
pub fn structure(b: &[u8]) -> Node {
    Node::field("DEX", format!("{} bytes", b.len()))
}
