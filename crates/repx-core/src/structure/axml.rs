//! Android binary XML.
use super::Node;
pub fn is_axml(_b: &[u8]) -> bool {
    false
}
pub fn structure(b: &[u8]) -> Node {
    Node::field("Android binary XML", format!("{} bytes", b.len()))
}
