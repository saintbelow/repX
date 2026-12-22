//! Android boot images.
use super::Node;
pub fn is_boot_image(_b: &[u8]) -> bool {
    false
}
pub fn structure(b: &[u8]) -> Node {
    Node::field("Android boot image", format!("{} bytes", b.len()))
}
