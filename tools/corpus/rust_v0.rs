// Source for repX's Rust demangling corpus: tools/make_demangle_corpus.py
// builds it twice, with legacy and with v0 symbol mangling.
use std::collections::{BTreeMap, HashMap};
use std::fmt;
pub trait Shape { fn area(&self) -> f64; fn name(&self) -> String { String::from("shape") } }
pub struct Circle { pub r: f64 }
pub struct Grid<T, const N: usize> { pub cells: [T; N] }
impl Shape for Circle { fn area(&self) -> f64 { 3.14 * self.r * self.r } }
impl<T: Copy + Default, const N: usize> Grid<T, N> { pub fn new() -> Self { Grid { cells: [T::default(); N] } } pub fn get(&self, i: usize) -> Option<&T> { self.cells.get(i) } }
impl fmt::Display for Circle { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "circle {}", self.r) } }
pub mod deep { pub mod inner { pub fn walk<F: Fn(&str) -> usize>(f: F, words: &[&str]) -> usize { words.iter().map(|w| f(w)).sum() } } }
#[inline(never)] pub fn count(m: &HashMap<String, Vec<u8>>, b: &BTreeMap<u32, (i64, char)>) -> usize { m.len() + b.len() }
#[inline(never)] pub fn refs<'a>(x: &'a mut [u16], y: *const i8, z: Box<dyn Shape + Send>, t: (bool, u128, i128)) -> &'a u16 { let _ = (y, z, t); &x[0] }
#[inline(never)] pub fn fnptr(f: fn(u32) -> u32, g: unsafe extern "C" fn(*mut u8)) -> u32 { let _ = g; f(1) }
pub fn main() {
    let c = Circle { r: 2.0 };
    let g: Grid<u8, 4> = Grid::new();
    let s: &dyn Shape = &c;
    let n = deep::inner::walk(|w| w.len(), &["a", "bc"]);
    let mut m = HashMap::new(); m.insert(String::from("k"), vec![1u8]);
    let mut b = BTreeMap::new(); b.insert(1u32, (2i64, 'c'));
    let mut v = [1u16, 2];
    extern "C" fn sink(_: *mut u8) {}
    println!("{} {} {:?} {} {} {} {}", c, s.area(), g.get(1), n, count(&m, &b), refs(&mut v, std::ptr::null(), Box::new(Circle { r: 1.0 }), (true, 1, -1)), fnptr(|x| x + 1, sink));
}
