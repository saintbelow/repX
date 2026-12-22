//! dyld shared cache.
use super::Node;
pub fn is_cache(_b: &[u8]) -> bool {
    false
}
pub fn structure(b: &[u8]) -> Node {
    Node::field("dyld shared cache", format!("{} bytes", b.len()))
}
