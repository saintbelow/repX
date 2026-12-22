//! Firmware formats.
use super::Node;
pub fn kind(_b: &[u8]) -> Option<&'static str> {
    None
}
pub fn structure(_b: &[u8]) -> Option<Node> {
    None
}
