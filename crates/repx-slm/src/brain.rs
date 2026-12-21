//! Running the larger model: Qwen3, fine-tuned for repX, in four bits.
//!
//! It is a separate file, made by `tools/slm/brain.py`, because it is some two
//! gigabytes. The arithmetic is in [`kernels`](crate::kernels) and is shared
//! out over the processor's cores by a [`Pool`].

use crate::kernels::{self, BLOCK, Q4, Q8};
use crate::pool::Pool;
use crate::train::Learned;
use crate::vocab::Vocab;
use repx_core::Json;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

pub(crate) struct Matrix {
    four: bool,
    pub rows: usize,
    pub cols: usize,
    /// Where it begins in the file.
    at: usize,
}

pub(crate) struct Layer {
    pub q: Matrix,
    pub k: Matrix,
    pub v: Matrix,
    pub o: Matrix,
    pub up: Matrix,
    pub gate: Matrix,
    pub down: Matrix,
    pub n1: Vec<f32>,
    pub n2: Vec<f32>,
    pub qn: Vec<f32>,
    pub kn: Vec<f32>,
}

pub struct Brain {
    file: Vec<u8>,
    pub(crate) pool: Pool,
    pub vocab: Vocab,
    /// What it is and what it was made from, for showing.
    pub name: String,
    pub(crate) dim: usize,
    pub(crate) heads: usize,
    /// Heads that keys and values have; several of the others share each.
    pub(crate) kv: usize,
    pub(crate) head: usize,
    turns: Vec<f32>,
    pub(crate) embed: Matrix,
    pub(crate) layers: Vec<Layer>,
    pub(crate) norm: Vec<f32>,
    /// What it learned here, on top of the weights in the file.
    learned: RwLock<Option<Arc<Learned>>>,
}

/// What has been read: every token, and the keys and values of every layer.
#[derive(Clone, Default)]
pub struct Memory {
    pub ids: Vec<u32>,
    k: Vec<Vec<f32>>,
    v: Vec<Vec<f32>>,
}

/// Lets threads write to parts of one array that don't overlap.
pub(crate) struct Out(*mut f32, usize);
// SAFETY: each part of a job writes only to places of its own.
unsafe impl Sync for Out {}

impl Out {
    pub fn new(v: &mut [f32]) -> Out {
        Out(v.as_mut_ptr(), v.len())
    }

    fn set(&self, i: usize, v: f32) {
        assert!(i < self.1);
        // SAFETY: in bounds, and no other part writes here.
        unsafe { *self.0.add(i) = v }
    }

    /// SAFETY: no two parts may ask for overlapping ranges.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn part(&self, at: usize, n: usize) -> &mut [f32] {
        assert!(at + n <= self.1);
        std::slice::from_raw_parts_mut(self.0.add(at), n)
    }
}

pub(crate) fn dot(a: &[f32], b: &[f32]) -> f32 {
    let mut s = [0f32; 16];
    for (x, y) in a.chunks_exact(16).zip(b.chunks_exact(16)) {
        for i in 0..16 {
            s[i] += x[i] * y[i];
        }
    }
    s.iter().sum()
}

fn turn_by(x: &mut [f32], angles: &[(f32, f32)]) {
    let (a, b) = x.split_at_mut(x.len() / 2);
    for ((a, b), (s, c)) in a.iter_mut().zip(b).zip(angles) {
        (*a, *b) = (*a * c - *b * s, *a * s + *b * c);
    }
}

/// `e` to a power, close enough for a gate and quick to do in bulk.
pub(crate) fn exp(x: f32) -> f32 {
    let x = (x * std::f32::consts::LOG2_E).clamp(-120.0, 120.0);
    let whole = x.floor();
    let f = x - whole;
    let p = 1.0
        + f * (std::f32::consts::LN_2
            + f * (0.240_226_5 + f * (0.055_504_1 + f * (0.009_618_1 + f * 0.001_333_4))));
    f32::from_bits(((whole as i32 + 127) << 23) as u32) * p
}

pub(crate) fn normal(x: &mut [f32], scale: &[f32]) {
    let mean = dot(x, x) / x.len() as f32;
    let k = 1.0 / (mean + 1e-6).sqrt();
    x.iter_mut().zip(scale).for_each(|(x, s)| *x *= k * s);
}

impl Memory {
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Forget everything after the first `n` tokens.
    fn cut(&mut self, n: usize, head: usize) {
        self.ids.truncate(n);
        self.k
            .iter_mut()
            .chain(&mut self.v)
            .for_each(|x| x.truncate(n * head));
    }
}

/// The most tokens a conversation may hold.
pub const CONTEXT: usize = 8192;
/// Tokens read at once.
const BATCH: usize = 64;

impl Brain {
    pub fn read(file: Vec<u8>, threads: usize) -> Result<Brain, String> {
        let bad = |what: &str| format!("not a model for repX: {what}");
        let rest = file
            .strip_prefix(b"REPXBRN1")
            .ok_or(bad("wrong beginning"))?;
        let n = rest
            .get(..4)
            .map(|n| u32::from_le_bytes([n[0], n[1], n[2], n[3]]) as usize)
            .ok_or(bad("cut short"))?;
        let head = rest
            .get(4..n.saturating_add(4))
            .and_then(|h| std::str::from_utf8(h).ok())
            .ok_or(bad("cut short"))?;
        let head = Json::parse(head).map_err(|e| bad(&e.to_string()))?;
        // Data begins at the next multiple of 64.
        let base = (12 + n).next_multiple_of(64);
        let size = |k: &str| {
            head.get(k)
                .and_then(Json::as_u64)
                .map(|v| v as usize)
                .ok_or(bad(k))
        };
        let (dim, heads, kv, one, count) = (
            size("dim")?,
            size("heads")?,
            size("kv")?,
            size("head")?,
            size("layers")?,
        );
        let fine = dim % BLOCK == 0
            && (1..=16384).contains(&dim)
            && kv > 0
            && heads % kv == 0
            && heads > 0
            && one % 16 == 0
            && one > 0
            && heads * one <= 65536
            && (1..=200).contains(&count);
        if !fine {
            return Err(bad("sizes"));
        }
        let place = |name: &str| -> Result<(&str, usize, usize, usize, usize), String> {
            let t = head
                .get("tensors")
                .and_then(|t| t.get(name))
                .ok_or(bad(name))?;
            let num = |i: usize| {
                t.at(i)
                    .and_then(Json::as_u64)
                    .map(|v| v as usize)
                    .ok_or(bad(name))
            };
            let kind = t.at(0).and_then(Json::as_str).ok_or(bad(name))?;
            let (rows, cols, at) = (num(1)?, num(2)?, num(3)?);
            let row = match kind {
                "q4" if cols % BLOCK == 0 => cols / BLOCK * Q4,
                "q8" if cols % BLOCK == 0 => cols / BLOCK * Q8,
                "f32" => cols.checked_mul(4).ok_or(bad(name))?,
                "raw" => cols,
                _ => return Err(bad(name)),
            };
            let len = rows.checked_mul(row).ok_or(bad(name))?;
            let at = base.checked_add(at).ok_or(bad(name))?;
            if at.checked_add(len).map_or(true, |end| end > file.len()) {
                return Err(bad("cut short"));
            }
            Ok((kind, rows, cols, at, len))
        };
        let matrix = |name: String, rows: usize, cols: usize| {
            let (kind, r, c, at, _) = place(&name)?;
            if !kind.starts_with('q') || c != cols || rows != 0 && r != rows {
                return Err(bad(&name));
            }
            Ok(Matrix {
                four: kind == "q4",
                rows: r,
                cols: c,
                at,
            })
        };
        let floats = |name: String, n: usize| {
            let (kind, _, c, at, len) = place(&name)?;
            if kind != "f32" || c != n || len != n * 4 {
                return Err(bad(&name));
            }
            Ok(file[at..at + len]
                .chunks_exact(4)
                .map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .collect::<Vec<f32>>())
        };
        let raw = |name: &str| place(name).map(|(_, _, _, at, len)| &file[at..at + len]);
        let marks = head.get("marks").and_then(Json::as_array).unwrap_or(&[]);
        let marks = marks
            .iter()
            .filter_map(|m| Some((m.at(0)?.as_str()?.to_string(), m.at(1)?.as_u64()? as u32)))
            .collect();
        let vocab = Vocab::read(raw("words")?, raw("joins")?, marks).ok_or(bad("its words"))?;
        let inner = size("inner")?;
        let layers = (0..count)
            .map(|i| {
                Ok(Layer {
                    q: matrix(format!("{i}.q"), heads * one, dim)?,
                    k: matrix(format!("{i}.k"), kv * one, dim)?,
                    v: matrix(format!("{i}.v"), kv * one, dim)?,
                    o: matrix(format!("{i}.o"), dim, heads * one)?,
                    up: matrix(format!("{i}.up"), inner, dim)?,
                    gate: matrix(format!("{i}.gate"), inner, dim)?,
                    down: matrix(format!("{i}.down"), dim, inner)?,
                    n1: floats(format!("{i}.n1"), dim)?,
                    n2: floats(format!("{i}.n2"), dim)?,
                    qn: floats(format!("{i}.qn"), one)?,
                    kn: floats(format!("{i}.kn"), one)?,
                })
            })
            .collect::<Result<_, String>>()?;
        let theta = head
            .get("theta")
            .and_then(Json::as_u64)
            .unwrap_or(1_000_000) as f32;
        Ok(Brain {
            embed: matrix("embed".into(), 0, dim)?,
            norm: floats("norm".into(), dim)?,
            turns: (0..one / 2)
                .map(|i| theta.powf(-2.0 * i as f32 / one as f32))
                .collect(),
            name: head
                .get("name")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string(),
            pool: Pool::new(threads),
            learned: RwLock::new(None),
            layers,
            vocab,
            dim,
            heads,
            kv,
            head: one,
            file,
        })
    }

    pub(crate) fn row(&self, m: &Matrix, r: usize) -> &[u8] {
        let n = m.cols / BLOCK * if m.four { Q4 } else { Q8 };
        &self.file[m.at + r * n..m.at + (r + 1) * n]
    }

    /// Several rows of input by a matrix.
    pub(crate) fn times(&self, m: &Matrix, x: &[f32], out: &mut [f32]) {
        let (n, blocks) = (x.len() / m.cols, m.cols / BLOCK);
        let mut rounded: Vec<(Vec<i8>, Vec<f32>)> = vec![(vec![0; m.cols], vec![0.0; blocks]); n];
        for (x, (b, s)) in x.chunks_exact(m.cols).zip(&mut rounded) {
            kernels::round(x, b, s);
        }
        let place = Out::new(out);
        const ROWS: usize = 32;
        // Two by two where the processor can, which is several times as fast.
        let woven: Vec<(Vec<i8>, Vec<f32>)> = if n > 1 && kernels::pairs() {
            let both = |p: &[(Vec<i8>, Vec<f32>)]| {
                (
                    kernels::weave(&p[0].0, &p[1].0),
                    kernels::weave_scales(&p[0].1, &p[1].1),
                )
            };
            rounded.chunks_exact(2).map(both).collect()
        } else {
            vec![]
        };
        self.pool.run(m.rows.div_ceil(ROWS), &|part| {
            let end = ((part + 1) * ROWS).min(m.rows);
            let mut r = part * ROWS;
            let mut open = kernels::Opened::default();
            let put = |i: usize, r: usize, y: [f32; 4]| {
                place.set(i * m.rows + r, y[0]);
                place.set((i + 1) * m.rows + r, y[1]);
                place.set(i * m.rows + r + 1, y[2]);
                place.set((i + 1) * m.rows + r + 1, y[3]);
            };
            while r < end {
                let two = !woven.is_empty() && r + 1 < end;
                let mut i = 0;
                if two {
                    open.set(m.four, [self.row(m, r), self.row(m, r + 1)]);
                    for group in woven.chunks(4) {
                        if let [a, b, c, d] = group {
                            let y = kernels::dot2(
                                &open,
                                [&a.0, &b.0, &c.0, &d.0],
                                [&a.1, &b.1, &c.1, &d.1],
                            );
                            y.into_iter()
                                .enumerate()
                                .for_each(|(k, y)| put(i + k * 2, r, y));
                        } else {
                            for (k, x) in group.iter().enumerate() {
                                let [y] = kernels::dot2(&open, [&x.0], [&x.1]);
                                put(i + k * 2, r, y);
                            }
                        }
                        i += group.len() * 2;
                    }
                }
                for r in r..r + 1 + usize::from(two) {
                    let w = self.row(m, r);
                    let mut i = i;
                    while i + 4 <= n {
                        let x = [0, 1, 2, 3].map(|k| &rounded[i + k]);
                        let y = kernels::dot4(m.four, w, x.map(|x| &x.0[..]), x.map(|x| &x.1[..]));
                        for (k, y) in y.into_iter().enumerate() {
                            place.set((i + k) * m.rows + r, y);
                        }
                        i += 4;
                    }
                    for (i, (b, s)) in rounded.iter().enumerate().skip(i) {
                        place.set(i * m.rows + r, kernels::dot(m.four, w, b, s));
                    }
                }
                r += 1 + usize::from(two);
            }
        });
    }

    /// How far each pair of numbers is turned at a place in the text.
    fn angles(&self, at: usize) -> Vec<(f32, f32)> {
        self.turns
            .iter()
            .map(|t| (at as f32 * t).sin_cos())
            .collect()
    }

    /// Turn a query or key by its place in the text.
    pub(crate) fn turn(&self, x: &mut [f32], at: usize) {
        turn_by(x, &self.angles(at));
    }

    /// Add what was learned here, or take it away again.
    pub fn set_learned(&self, l: Option<Arc<Learned>>) {
        *self.learned.write().unwrap_or_else(PoisonError::into_inner) = l;
    }

    pub fn learned(&self) -> Option<Arc<Learned>> {
        self.learned
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The words of some tokens as numbers.
    pub(crate) fn embedded(&self, ids: &[u32]) -> Vec<f32> {
        let mut x = vec![0f32; ids.len() * self.dim];
        for (x, id) in x.chunks_exact_mut(self.dim).zip(ids) {
            kernels::expand(
                self.embed.four,
                self.row(&self.embed, *id as usize % self.embed.rows),
                x,
            );
        }
        x
    }

    pub(crate) fn is_four(&self, m: &Matrix) -> bool {
        m.four
    }

    /// The opposite of [`turn`](Self::turn).
    pub(crate) fn turn_back(&self, x: &mut [f32], at: usize) {
        let (a, b) = x.split_at_mut(self.head / 2);
        for ((a, b), t) in a.iter_mut().zip(b).zip(&self.turns) {
            let (s, c) = (at as f32 * t).sin_cos();
            (*a, *b) = (*a * c + *b * s, *b * c - *a * s);
        }
    }

    /// Read tokens. Returns how likely each token is to come next, before
    /// scaling.
    fn step(&self, mem: &mut Memory, ids: &[u32]) -> Vec<f32> {
        let (n, d, h, before) = (ids.len(), self.dim, self.head, mem.len());
        if mem.k.is_empty() {
            mem.k = vec![vec![]; self.layers.len() * self.kv];
            mem.v = mem.k.clone();
        }
        let mut x = self.embedded(ids);
        let learned = self.learned();
        let wide = self.heads * h;
        let (mut q, mut k, mut v) = (
            vec![0f32; n * wide],
            vec![0f32; n * self.kv * h],
            vec![0f32; n * self.kv * h],
        );
        // The same for every layer, and slow to work out.
        let angles: Vec<_> = (0..n).map(|i| self.angles(before + i)).collect();
        let mut back = vec![0f32; n * d];
        for (l, layer) in self.layers.iter().enumerate() {
            let mut y = x.clone();
            y.chunks_exact_mut(d).for_each(|y| normal(y, &layer.n1));
            let more = learned.as_ref().and_then(|e| e.layer(l, self.layers.len()));
            self.times(&layer.q, &y, &mut q);
            self.times(&layer.k, &y, &mut k);
            self.times(&layer.v, &y, &mut v);
            if let Some(m) = more {
                m.q.add(&y, &mut q);
                m.v.add(&y, &mut v);
            }
            for i in 0..n {
                for q in q[i * wide..(i + 1) * wide].chunks_exact_mut(h) {
                    normal(q, &layer.qn);
                    turn_by(q, &angles[i]);
                }
                for (g, k) in k[i * self.kv * h..(i + 1) * self.kv * h]
                    .chunks_exact_mut(h)
                    .enumerate()
                {
                    normal(k, &layer.kn);
                    turn_by(k, &angles[i]);
                    mem.k[l * self.kv + g].extend_from_slice(k);
                    mem.v[l * self.kv + g].extend_from_slice(&v[(i * self.kv + g) * h..][..h]);
                }
            }
            let mut mixed = vec![0f32; n * wide];
            let place = Out::new(&mut mixed);
            let share = self.heads / self.kv;
            self.pool.run(self.heads, &|a| {
                let (keys, values) = (
                    &mem.k[l * self.kv + a / share],
                    &mem.v[l * self.kv + a / share],
                );
                let mut w = vec![0f32; before + n];
                for i in 0..n {
                    let q = &q[i * wide + a * h..][..h];
                    let seen = &mut w[..before + i + 1];
                    let mut top = f32::MIN;
                    for (w, k) in seen.iter_mut().zip(keys.chunks_exact(h)) {
                        *w = dot(q, k) / (h as f32).sqrt();
                        top = top.max(*w);
                    }
                    let mut sum = 0.0;
                    for w in seen.iter_mut() {
                        *w = exp(*w - top);
                        sum += *w;
                    }
                    // SAFETY: each head of each token has a place of its own.
                    let out = unsafe { place.part(i * wide + a * h, h) };
                    for (w, v) in seen.iter().zip(values.chunks_exact(h)) {
                        let w = w / sum;
                        out.iter_mut().zip(v).for_each(|(o, v)| *o += w * v);
                    }
                }
            });
            self.times(&layer.o, &mixed, &mut back);
            if let Some(m) = more {
                m.o.add(&mixed, &mut back);
            }
            x.iter_mut().zip(&back).for_each(|(x, y)| *x += y);
            let mut y = x.clone();
            y.chunks_exact_mut(d).for_each(|y| normal(y, &layer.n2));
            let inner = layer.up.rows;
            let (mut up, mut gate) = (vec![0f32; n * inner], vec![0f32; n * inner]);
            self.times(&layer.up, &y, &mut up);
            self.times(&layer.gate, &y, &mut gate);
            let gated = Out::new(&mut up);
            const GATES: usize = 2048;
            self.pool.run(gate.len().div_ceil(GATES), &|part| {
                let at = part * GATES;
                let gate = &gate[at..(at + GATES).min(gate.len())];
                // SAFETY: each part has a stretch of its own.
                let up = unsafe { gated.part(at, gate.len()) };
                up.iter_mut()
                    .zip(gate)
                    .for_each(|(u, g)| *u *= g / (1.0 + exp(-g)));
            });
            self.times(&layer.down, &up, &mut back);
            if let Some(m) = more {
                m.down.add(&up, &mut back);
            }
            x.iter_mut().zip(&back).for_each(|(x, y)| *x += y);
        }
        mem.ids.extend_from_slice(ids);
        let last = &mut x[(n - 1) * d..];
        normal(last, &self.norm);
        let mut out = vec![0f32; self.embed.rows];
        self.times(&self.embed, last, &mut out);
        out
    }

    /// Read a whole text, keeping as much as possible of what was read before.
    /// `None` if it is too long, or if `go_on` says to stop.
    pub fn hear(
        &self,
        mem: &mut Memory,
        ids: &[u32],
        go_on: &dyn Fn() -> bool,
    ) -> Option<Vec<f32>> {
        if ids.is_empty() || ids.len() >= CONTEXT {
            return None;
        }
        let same = mem.ids.iter().zip(ids).take_while(|(a, b)| a == b).count();
        mem.cut(same.min(ids.len() - 1), self.head);
        let mut out = None;
        for part in ids[mem.len()..].chunks(BATCH) {
            if !go_on() {
                return None;
            }
            out = Some(self.step(mem, part));
        }
        out
    }

    /// Read a little more of a text: at most [`BATCH`] tokens. Returns the scores
    /// once all of it has been read, so that a caller can do other things in
    /// between.
    pub fn hear_some(&self, mem: &mut Memory, ids: &[u32]) -> Option<Vec<f32>> {
        let same = mem.ids.iter().zip(ids).take_while(|(a, b)| a == b).count();
        mem.cut(same.min(ids.len().checked_sub(1)?), self.head);
        let from = mem.len();
        let to = (from + BATCH).min(ids.len());
        let s = self.step(mem, &ids[from..to]);
        (to == ids.len()).then_some(s)
    }

    /// Read one more token, usually the one just chosen.
    pub fn next(&self, mem: &mut Memory, id: u32) -> Option<Vec<f32>> {
        (mem.len() < CONTEXT).then(|| self.step(mem, &[id]))
    }
}

static SHARED: OnceLock<Arc<Brain>> = OnceLock::new();

/// Use this model from now on, wherever the larger one is asked for.
pub fn provide(b: Brain) -> bool {
    SHARED.set(Arc::new(b)).is_ok()
}

/// The larger model, if there is one.
pub fn shared() -> Option<Arc<Brain>> {
    SHARED.get().cloned()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A model of a few thousand numbers with every part of the real one.
    pub fn tiny_file() -> Vec<u8> {
        let (dim, inner, head, heads, kv, words) =
            (64usize, 96usize, 16usize, 4usize, 2usize, 64usize);
        let mut seed = 11u32;
        let mut next = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            ((seed >> 8) as f32 / (1 << 24) as f32 - 0.5) * 0.7
        };
        let (mut data, mut list) = (Vec::<u8>::new(), Vec::<String>::new());
        let mut put = |name: String, kind: &str, rows: usize, cols: usize, b: Vec<u8>| {
            list.push(format!(
                "\"{name}\":[\"{kind}\",{rows},{cols},{}]",
                data.len()
            ));
            data.extend(b);
            data.resize(data.len().next_multiple_of(64), 0);
        };
        let mut matrix = |rows: usize, cols: usize, four: bool| -> Vec<u8> {
            (0..rows)
                .flat_map(|_| kernels::pack(four, &(0..cols).map(|_| next()).collect::<Vec<_>>()))
                .collect()
        };
        let ones = |n: usize| {
            (0..n)
                .flat_map(|i| (0.8f32 + (i % 5) as f32 * 0.1).to_le_bytes())
                .collect::<Vec<u8>>()
        };
        // Sixty-four tokens of one letter each, and one join.
        let mut w: Vec<u8> = (0..words as u8 - 1)
            .flat_map(|i| [1, 0, b'@' + i])
            .collect();
        w.extend([2, 0, b'A', b'B']);
        let n = w.len();
        put("words".into(), "raw", 1, n, w);
        put(
            "joins".into(),
            "raw",
            1,
            12,
            [1u32, 2, words as u32 - 1]
                .iter()
                .flat_map(|n| n.to_le_bytes())
                .collect(),
        );
        put("embed".into(), "q8", words, dim, matrix(words, dim, false));
        put("norm".into(), "f32", 1, dim, ones(dim));
        for l in 0..3 {
            for (name, r, c) in [
                ("q", heads * head, dim),
                ("k", kv * head, dim),
                ("v", kv * head, dim),
                ("o", dim, heads * head),
                ("up", inner, dim),
                ("gate", inner, dim),
                ("down", dim, inner),
            ] {
                put(format!("{l}.{name}"), "q4", r, c, matrix(r, c, true));
            }
            for (name, n) in [("n1", dim), ("n2", dim), ("qn", head), ("kn", head)] {
                put(format!("{l}.{name}"), "f32", 1, n, ones(n));
            }
        }
        let head = format!(
            "{{\"name\":\"tiny\",\"dim\":{dim},\"layers\":3,\"heads\":{heads},\"kv\":{kv},\"head\":{head},\"inner\":{inner},\"theta\":10000,\"marks\":[[\"<|im_end|>\",70]],\"tensors\":{{{}}}}}",
            list.join(",")
        );
        let mut out = b"REPXBRN1".to_vec();
        out.extend((head.len() as u32).to_le_bytes());
        out.extend(head.bytes());
        out.resize(out.len().next_multiple_of(64), 0);
        out.extend(data);
        out
    }

    pub fn tiny() -> Brain {
        Brain::read(tiny_file(), 3).unwrap()
    }

    #[test]
    fn reading_in_parts_or_again_makes_no_difference() {
        let b = tiny();
        let ids: Vec<u32> = (0..70).map(|i| (i * 7 + 3) % 64).collect();
        let whole = b.hear(&mut Memory::default(), &ids, &|| true).unwrap();
        let mut one = Memory::default();
        let mut last = vec![];
        for id in &ids {
            last = b.next(&mut one, *id).unwrap();
        }
        // Reading several at once adds up in another order. A last digit can then
        // round the other way, which is all that may differ.
        let close = |a: &[f32], b: &[f32]| {
            let far = a
                .iter()
                .zip(b)
                .map(|(a, b)| (a - b).abs())
                .fold(0f32, f32::max);
            far < 0.05
        };
        assert!(close(&whole, &last));
        // Going back to an earlier point and on again.
        let mut other = ids[..40].to_vec();
        other.extend([9, 9, 9]);
        let a = b.hear(&mut one, &other, &|| true).unwrap();
        assert!(close(
            &a,
            &b.hear(&mut Memory::default(), &other, &|| true).unwrap()
        ));
        assert_eq!(one.len(), 43);
        let mut some = Memory::default();
        let mut parts = 0;
        let s = loop {
            parts += 1;
            if let Some(s) = b.hear_some(&mut some, &ids) {
                break s;
            }
        };
        assert!(parts == 2 && close(&s, &whole));
        assert!(
            b.hear(&mut some, &[], &|| true).is_none()
                && b.hear(&mut some, &ids, &|| false).is_none()
                || some.len() == 70
        );
        assert_eq!(b.vocab.encode("ABA<|im_end|>", true), [63, 1, 70]);
        assert_eq!(
            b.vocab
                .encode("<|im_end|>", false)
                .iter()
                .filter(|i| **i == 70)
                .count(),
            0
        );
    }

    #[test]
    fn no_damage_to_the_file_can_crash_it() {
        let whole = tiny_file();
        let n = u32::from_le_bytes([whole[8], whole[9], whole[10], whole[11]]) as usize + 12;
        for cut in [0, 8, 11, 100, n, n + 500, whole.len() - 1] {
            assert!(Brain::read(whole[..cut].to_vec(), 1).is_err(), "{cut}");
        }
        let (mut seed, mut ran) = (9u64, 0);
        for i in 0..1500 {
            let mut b = whole.clone();
            for _ in 0..=i % 3 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let at = (seed >> 33) as usize % if i % 6 == 0 { b.len() } else { n };
                b[at] = if i % 2 == 0 {
                    b"0123456789"[(seed >> 20) as usize % 10]
                } else {
                    (seed >> 24) as u8
                };
            }
            if let Ok(b) = Brain::read(b, 1) {
                b.hear(
                    &mut Memory::default(),
                    &b.vocab
                        .encode("ABC", true)
                        .iter()
                        .chain(&[1])
                        .copied()
                        .collect::<Vec<_>>(),
                    &|| true,
                );
                ran += 1;
            }
        }
        assert!(ran > 20, "{ran}");
    }

    #[test]
    fn quick_exp_is_close() {
        for i in -400..200 {
            let x = i as f32 / 10.0;
            assert!(
                (exp(x) / x.exp() - 1.0).abs() < 2e-4,
                "{x}: {} {}",
                exp(x),
                x.exp()
            );
        }
    }
}
