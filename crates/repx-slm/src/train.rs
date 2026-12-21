//! Fine-tuning the larger model here, on this computer.
//!
//! The weights in the file never change. Beside a few matrices of the last
//! layers stand two thin ones whose product is added to them (LoRA), and only
//! those learn: some four megabytes, kept in a file of their own, that can be
//! thrown away. The layers before are read once for each lesson and remembered,
//! which makes this practical on a processor.
//!
//! The arithmetic going backwards is written out by hand and checked against
//! small nudges in the tests.

use crate::brain::{dot, exp, normal, Brain, Layer, Matrix, Out};
use crate::kernels::{self, BLOCK};
use std::sync::Arc;

/// A thin addition to a matrix: `scale * b * (a * x)`.
#[derive(Clone, Debug, PartialEq)]
pub struct Thin {
    pub inside: usize,
    pub outside: usize,
    /// `RANK` rows of `inside` numbers.
    pub a: Vec<f32>,
    /// `outside` rows of `RANK` numbers.
    pub b: Vec<f32>,
}

const RANK: usize = 8;
const SCALE: f32 = 2.0;

impl Thin {
    fn new(m: &Matrix, seed: &mut u64) -> Thin {
        let mut next = || {
            *seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((*seed >> 40) as f32 / (1 << 24) as f32 - 0.5) * 2.0
        };
        let k = 1.0 / (m.cols as f32).sqrt();
        Thin {
            inside: m.cols,
            outside: m.rows,
            a: (0..RANK * m.cols).map(|_| next() * k).collect(),
            b: vec![0.0; m.rows * RANK],
        }
    }

    /// The narrow middle: `a * x`.
    fn middle(&self, x: &[f32]) -> [f32; RANK] {
        let mut m = [0.0; RANK];
        for (m, a) in m.iter_mut().zip(self.a.chunks_exact(self.inside)) {
            *m = wide_dot(a, x);
        }
        m
    }

    /// Add its part to the result of the matrix it stands beside.
    pub fn add(&self, x: &[f32], out: &mut [f32]) {
        for (x, out) in x
            .chunks_exact(self.inside)
            .zip(out.chunks_exact_mut(self.outside))
        {
            let m = self.middle(x);
            for (o, b) in out.iter_mut().zip(self.b.chunks_exact(RANK)) {
                *o += SCALE * m.iter().zip(b).map(|(m, b)| m * b).sum::<f32>();
            }
        }
    }

    /// Going backwards: what a change to the output asks of the input and of
    /// these numbers. `g` is added to `to`.
    fn back(&self, x: &[f32], g: &[f32], to: &mut [f32], change: &mut Thin) {
        for ((x, g), to) in x
            .chunks_exact(self.inside)
            .zip(g.chunks_exact(self.outside))
            .zip(to.chunks_exact_mut(self.inside))
        {
            let m = self.middle(x);
            let mut gm = [0.0; RANK];
            for ((g, b), cb) in g
                .iter()
                .zip(self.b.chunks_exact(RANK))
                .zip(change.b.chunks_exact_mut(RANK))
            {
                for r in 0..RANK {
                    gm[r] += SCALE * g * b[r];
                    cb[r] += SCALE * g * m[r];
                }
            }
            for (r, gm) in gm.iter().enumerate() {
                let row = r * self.inside..(r + 1) * self.inside;
                for ((to, a), (ca, x)) in to
                    .iter_mut()
                    .zip(&self.a[row.clone()])
                    .zip(change.a[row].iter_mut().zip(x))
                {
                    *to += gm * a;
                    *ca += gm * x;
                }
            }
        }
    }
}

/// `out += k0 * w0 + k1 * w1 + k2 * w2 + k3 * w3`
fn add_four<const N: usize>(out: &mut [f32], w: &[[f32; N]; 4], k: [f32; 4]) {
    let n = out.len();
    let [a, b, c, d] = w;
    let (a, b, c, d) = (&a[..n], &b[..n], &c[..n], &d[..n]);
    for i in 0..n {
        out[i] += k[0] * a[i] + k[1] * b[i] + k[2] * c[i] + k[3] * d[i];
    }
}

/// `dot` for any length.
fn wide_dot(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len() / 16 * 16;
    dot(&a[..n], &b[..n]) + a[n..].iter().zip(&b[n..]).map(|(a, b)| a * b).sum::<f32>()
}

/// What one layer learned.
#[derive(Clone, Debug, PartialEq)]
pub struct Extra {
    pub q: Thin,
    pub v: Thin,
    pub o: Thin,
    pub down: Thin,
}

impl Extra {
    fn parts(&self) -> [&Thin; 4] {
        [&self.q, &self.v, &self.o, &self.down]
    }

    fn parts_mut(&mut self) -> [&mut Thin; 4] {
        [&mut self.q, &mut self.v, &mut self.o, &mut self.down]
    }
}

/// Everything learned here, for the last few layers.
#[derive(Clone, Debug, PartialEq)]
pub struct Learned {
    layers: Vec<Extra>,
    /// How many lessons went into it.
    pub lessons: u32,
}

impl Learned {
    /// Nothing learned yet, with room in the last `layers` layers.
    pub fn new(b: &Brain, layers: usize) -> Learned {
        let mut seed = 20_261_221;
        let from = b.layers.len().saturating_sub(layers);
        let each = b.layers[from..].iter().map(|l| Extra {
            q: Thin::new(&l.q, &mut seed),
            v: Thin::new(&l.v, &mut seed),
            o: Thin::new(&l.o, &mut seed),
            down: Thin::new(&l.down, &mut seed),
        });
        Learned {
            layers: each.collect(),
            lessons: 0,
        }
    }

    pub(crate) fn layer(&self, l: usize, of: usize) -> Option<&Extra> {
        self.layers
            .get(l.checked_sub(of - self.layers.len().min(of))?)
    }

    fn numbers(&mut self) -> impl Iterator<Item = &mut Vec<f32>> {
        self.layers
            .iter_mut()
            .flat_map(|e| e.parts_mut())
            .flat_map(|t| [&mut t.a, &mut t.b])
    }

    pub fn write(&self) -> Vec<u8> {
        let mut out = b"REPXLRN1".to_vec();
        out.extend((self.layers.len() as u32).to_le_bytes());
        out.extend(self.lessons.to_le_bytes());
        for t in self.layers.iter().flat_map(Extra::parts) {
            out.extend((t.inside as u32).to_le_bytes());
            out.extend((t.outside as u32).to_le_bytes());
            t.a.iter()
                .chain(&t.b)
                .for_each(|v| out.extend(v.to_le_bytes()));
        }
        out
    }

    /// Read it back, if it belongs to this model.
    pub fn read(bytes: &[u8], b: &Brain) -> Option<Learned> {
        let mut rest = bytes.strip_prefix(b"REPXLRN1")?;
        let mut number = |n: usize| -> Option<Vec<u8>> {
            let (a, b) = (rest.get(..n)?, rest.get(n..)?);
            rest = b;
            Some(a.to_vec())
        };
        let mut small = || number(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        let (count, lessons) = (small()? as usize, small()?);
        if count == 0 || count > b.layers.len() {
            return None;
        }
        let mut l = Learned::new(b, count);
        l.lessons = lessons;
        for t in l.layers.iter_mut().flat_map(Extra::parts_mut) {
            let size = number(8)?;
            let want = [
                (t.inside as u32).to_le_bytes(),
                (t.outside as u32).to_le_bytes(),
            ]
            .concat();
            if size != want {
                return None;
            }
            for v in [&mut t.a, &mut t.b] {
                let c = number(v.len() * 4)?;
                for (v, c) in v.iter_mut().zip(c.chunks_exact(4)) {
                    *v = f32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                    if !v.is_finite() {
                        return None;
                    }
                }
            }
        }
        Some(l)
    }
}

/// A lesson: tokens, which of them are to be learned, and how much it counts.
#[derive(Clone, Debug)]
pub struct Lesson {
    pub ids: Vec<u32>,
    pub mine: Vec<bool>,
    pub weight: f32,
}

/// A lesson as far as the layers that learn, which never changes. Getting there
/// is most of the work, so it is done once.
pub struct Read {
    x: Vec<f32>,
    n: usize,
    /// Places whose next token is to be learned, and that token.
    goals: Vec<(usize, u32)>,
    weight: f32,
}

/// What a layer worked out on the way, needed again on the way back.
struct Kept {
    x: Vec<f32>,
    y: Vec<f32>,
    /// Queries and keys before and after they were scaled and turned.
    q0: Vec<f32>,
    k0: Vec<f32>,
    q: Vec<f32>,
    k: Vec<f32>,
    v: Vec<f32>,
    /// How much each token looked at each before it, for every head.
    look: Vec<f32>,
    mixed: Vec<f32>,
    x1: Vec<f32>,
    up: Vec<f32>,
    gate: Vec<f32>,
    h: Vec<f32>,
}

/// Undo `normal`: from a change to its output to a change to its input.
fn normal_back(x: &[f32], scale: &[f32], g: &[f32], to: &mut [f32]) {
    let n = x.len() as f32;
    let r = 1.0 / (wide_dot(x, x) / n + 1e-6).sqrt();
    let along: f32 = x
        .iter()
        .zip(scale)
        .zip(g)
        .map(|((x, s), g)| x * s * g)
        .sum();
    for (((to, x), s), g) in to.iter_mut().zip(x).zip(scale).zip(g) {
        *to += r * s * g - r * r * r / n * x * along;
    }
}

pub struct Trainer<'b> {
    b: &'b Brain,
    pub learned: Learned,
    /// Running averages of each change and of its square, for steady steps.
    first: Learned,
    second: Learned,
    steps: i32,
    /// Leave out the rounding to eight bits, which has no slope to check.
    exact: bool,
}

impl<'b> Trainer<'b> {
    pub fn new(b: &'b Brain, learned: Learned) -> Trainer<'b> {
        let mut none = learned.clone();
        none.numbers().for_each(|v| v.fill(0.0));
        Trainer {
            b,
            first: none.clone(),
            second: none,
            learned,
            steps: 0,
            exact: false,
        }
    }

    fn times(&self, m: &Matrix, x: &[f32], out: &mut [f32]) {
        if !self.exact {
            return self.b.times(m, x, out);
        }
        let mut row = vec![0f32; m.cols];
        for r in 0..m.rows {
            kernels::expand(self.b.is_four(m), self.b.row(m, r), &mut row);
            for (i, x) in x.chunks_exact(m.cols).enumerate() {
                out[i * m.rows + r] = wide_dot(&row, x);
            }
        }
    }

    /// From a change to a matrix's output to one of its input, added to `to`.
    fn times_back(&self, m: &Matrix, g: &[f32], to: &mut [f32]) {
        let n = g.len() / m.rows;
        // Each part of the work takes some of the columns for every row, few
        // enough that they stay close to the processor.
        const BLOCKS: usize = 8;
        const WIDE: usize = BLOCKS * BLOCK;
        const TOGETHER: usize = 4;
        let blocks = m.cols / BLOCK;
        let place = Out::new(to);
        let size = self.b.row(m, 0).len() / blocks;
        self.b.pool.run(blocks.div_ceil(BLOCKS), &|part| {
            let from = part * BLOCKS;
            let wide = (BLOCKS.min(blocks - from)) * BLOCK;
            let mut w = [[0f32; WIDE]; TOGETHER];
            for r in (0..m.rows).step_by(TOGETHER) {
                let rows = TOGETHER.min(m.rows - r);
                let mut fresh = true;
                for i in 0..n {
                    let mut k = [0f32; TOGETHER];
                    k[..rows].copy_from_slice(&g[i * m.rows + r..][..rows]);
                    if k == [0.0; TOGETHER] {
                        continue;
                    }
                    if fresh {
                        for (q, w) in w.iter_mut().enumerate().take(rows) {
                            let row = &self.b.row(m, r + q)[from * size..][..wide / BLOCK * size];
                            kernels::expand(self.b.is_four(m), row, &mut w[..wide]);
                        }
                        fresh = false;
                    }
                    // SAFETY: each part writes to its own columns.
                    let out = unsafe { place.part(i * m.cols + from * BLOCK, wide) };
                    add_four(out, &w, k);
                }
            }
        });
    }

    /// One layer forwards, over a whole lesson.
    fn forward(&self, layer: &Layer, extra: Option<&Extra>, x: Vec<f32>) -> (Kept, Vec<f32>) {
        let (b, d, h) = (self.b, self.b.dim, self.b.head);
        let n = x.len() / d;
        let (wide, narrow) = (b.heads * h, b.kv * h);
        let mut y = x.clone();
        y.chunks_exact_mut(d).for_each(|y| normal(y, &layer.n1));
        let (mut q0, mut k0, mut v) = (
            vec![0f32; n * wide],
            vec![0f32; n * narrow],
            vec![0f32; n * narrow],
        );
        self.times(&layer.q, &y, &mut q0);
        self.times(&layer.k, &y, &mut k0);
        self.times(&layer.v, &y, &mut v);
        if let Some(e) = extra {
            e.q.add(&y, &mut q0);
            e.v.add(&y, &mut v);
        }
        let turned = |x: &[f32], row: usize, scale: &[f32]| {
            let mut x = x.to_vec();
            for (i, x) in x.chunks_exact_mut(row).enumerate() {
                for x in x.chunks_exact_mut(h) {
                    normal(x, scale);
                    b.turn(x, i);
                }
            }
            x
        };
        let (q, k) = (turned(&q0, wide, &layer.qn), turned(&k0, narrow, &layer.kn));
        let share = b.heads / b.kv;
        let (mut look, mut mixed) = (vec![0f32; b.heads * n * n], vec![0f32; n * wide]);
        let (to_look, to_mixed) = (Out::new(&mut look), Out::new(&mut mixed));
        b.pool.run(b.heads, &|a| {
            let g = a / share;
            for i in 0..n {
                // SAFETY: each head of each token has places of its own.
                let (w, out) = unsafe {
                    (
                        to_look.part((a * n + i) * n, i + 1),
                        to_mixed.part(i * wide + a * h, h),
                    )
                };
                let qi = &q[i * wide + a * h..][..h];
                let mut top = f32::MIN;
                for (j, w) in w.iter_mut().enumerate() {
                    *w = dot(qi, &k[j * narrow + g * h..][..h]) / (h as f32).sqrt();
                    top = top.max(*w);
                }
                w.iter_mut().for_each(|w| *w = exp(*w - top));
                let sum: f32 = w.iter().sum();
                for (j, w) in w.iter_mut().enumerate() {
                    *w /= sum;
                    out.iter_mut()
                        .zip(&v[j * narrow + g * h..][..h])
                        .for_each(|(o, v)| *o += *w * v);
                }
            }
        });
        let mut x1 = vec![0f32; n * d];
        self.times(&layer.o, &mixed, &mut x1);
        if let Some(e) = extra {
            e.o.add(&mixed, &mut x1);
        }
        x1.iter_mut().zip(&x).for_each(|(a, b)| *a += b);
        let mut z = x1.clone();
        z.chunks_exact_mut(d).for_each(|z| normal(z, &layer.n2));
        let inner = layer.up.rows;
        let (mut up, mut gate) = (vec![0f32; n * inner], vec![0f32; n * inner]);
        self.times(&layer.up, &z, &mut up);
        self.times(&layer.gate, &z, &mut gate);
        let hidden: Vec<f32> = up
            .iter()
            .zip(&gate)
            .map(|(u, g)| u * g / (1.0 + exp(-g)))
            .collect();
        let mut x2 = vec![0f32; n * d];
        self.times(&layer.down, &hidden, &mut x2);
        if let Some(e) = extra {
            e.down.add(&hidden, &mut x2);
        }
        x2.iter_mut().zip(&x1).for_each(|(a, b)| *a += b);
        (
            Kept {
                x,
                y,
                q0,
                k0,
                q,
                k,
                v,
                look,
                mixed,
                x1,
                up,
                gate,
                h: hidden,
            },
            x2,
        )
    }

    /// The same layer backwards. `g` is what the layers after ask of its
    /// output; returns what this one asks of its input.
    fn backward(
        &self,
        layer: &Layer,
        extra: &Extra,
        change: &mut Extra,
        t: &Kept,
        g: Vec<f32>,
        last: bool,
    ) -> Vec<f32> {
        let (b, d, h) = (self.b, self.b.dim, self.b.head);
        let n = g.len() / d;
        let (wide, narrow, share) = (b.heads * h, b.kv * h, b.heads / b.kv);
        // The gate and the two matrices beside it.
        let mut gh = vec![0f32; t.h.len()];
        self.times_back(&layer.down, &g, &mut gh);
        extra.down.back(&t.h, &g, &mut gh, &mut change.down);
        let mut gz = vec![0f32; n * d];
        let (mut gu, mut gg) = (vec![0f32; gh.len()], vec![0f32; gh.len()]);
        for i in 0..gh.len() {
            let s = 1.0 / (1.0 + exp(-t.gate[i]));
            gu[i] = gh[i] * t.gate[i] * s;
            gg[i] = gh[i] * t.up[i] * (s + t.gate[i] * s * (1.0 - s));
        }
        self.times_back(&layer.up, &gu, &mut gz);
        self.times_back(&layer.gate, &gg, &mut gz);
        let mut gx1 = g;
        for i in 0..n {
            let at = i * d..(i + 1) * d;
            normal_back(&t.x1[at.clone()], &layer.n2, &gz[at.clone()], &mut gx1[at]);
        }
        // Attention.
        let mut gm = vec![0f32; n * wide];
        self.times_back(&layer.o, &gx1, &mut gm);
        extra.o.back(&t.mixed, &gx1, &mut gm, &mut change.o);
        let mut gq = vec![0f32; n * wide];
        // Heads that share keys and values add to the same places, so each
        // keeps its own sum until the end.
        let (mut gk, mut gv) = (vec![0f32; b.heads * n * h], vec![0f32; b.heads * n * h]);
        {
            let (gq, gk, gv) = (Out::new(&mut gq), Out::new(&mut gk), Out::new(&mut gv));
            b.pool.run(b.heads, &|a| {
                let shared = a / share;
                // SAFETY: each head has places of its own.
                let (gk, gv) = unsafe { (gk.part(a * n * h, n * h), gv.part(a * n * h, n * h)) };
                let mut s = vec![0f32; n];
                for i in 0..n {
                    let w = &t.look[(a * n + i) * n..][..i + 1];
                    let gm = &gm[i * wide + a * h..][..h];
                    let mut mean = 0.0;
                    for j in 0..=i {
                        let v = &t.v[j * narrow + shared * h..][..h];
                        s[j] = dot(gm, v);
                        mean += w[j] * s[j];
                        gv[j * h..][..h]
                            .iter_mut()
                            .zip(gm)
                            .for_each(|(o, g)| *o += w[j] * g);
                    }
                    // SAFETY: as above.
                    let gq = unsafe { gq.part(i * wide + a * h, h) };
                    let q = &t.q[i * wide + a * h..][..h];
                    for j in 0..=i {
                        let c = w[j] * (s[j] - mean) / (h as f32).sqrt();
                        let k = &t.k[j * narrow + shared * h..][..h];
                        gq.iter_mut().zip(k).for_each(|(o, k)| *o += c * k);
                        gk[j * h..][..h]
                            .iter_mut()
                            .zip(q)
                            .for_each(|(o, q)| *o += c * q);
                    }
                }
            });
        }
        let gather = |each: &[f32]| {
            let mut all = vec![0f32; n * narrow];
            for a in 0..b.heads {
                for j in 0..n {
                    let to = &mut all[j * narrow + a / share * h..][..h];
                    to.iter_mut()
                        .zip(&each[(a * n + j) * h..][..h])
                        .for_each(|(o, v)| *o += v);
                }
            }
            all
        };
        let (gk, gv) = (gather(&gk), gather(&gv));
        // Turn back and undo the scaling of queries and keys.
        let before = |g: &[f32], x: &[f32], row: usize, scale: &[f32]| {
            let mut out = vec![0f32; g.len()];
            for i in 0..n {
                for a in (0..row).step_by(h) {
                    let at = i * row + a..i * row + a + h;
                    let mut g = g[at.clone()].to_vec();
                    b.turn_back(&mut g, i);
                    normal_back(&x[at.clone()], scale, &g, &mut out[at]);
                }
            }
            out
        };
        let gq = before(&gq, &t.q0, wide, &layer.qn);
        let gk = before(&gk, &t.k0, narrow, &layer.kn);
        let mut gy = vec![0f32; n * d];
        extra.q.back(&t.y, &gq, &mut gy, &mut change.q);
        extra.v.back(&t.y, &gv, &mut gy, &mut change.v);
        if last {
            return vec![]; // nothing below it learns
        }
        self.times_back(&layer.q, &gq, &mut gy);
        self.times_back(&layer.k, &gk, &mut gy);
        self.times_back(&layer.v, &gv, &mut gy);
        let mut gx = gx1;
        for i in 0..n {
            let at = i * d..(i + 1) * d;
            normal_back(&t.x[at.clone()], &layer.n1, &gy[at.clone()], &mut gx[at]);
        }
        gx
    }

    fn first_layer(&self) -> usize {
        self.b.layers.len() - self.learned.layers.len()
    }

    /// Take a lesson through the layers that don't learn.
    fn read(&self, l: &Lesson) -> Option<Read> {
        let n = l.ids.len();
        let goals: Vec<(usize, u32)> = (1..n)
            .filter(|i| l.mine[*i])
            .map(|i| (i - 1, l.ids[i]))
            .collect();
        if n < 2 || goals.is_empty() {
            return None;
        }
        let mut x = self.b.embedded(&l.ids);
        for layer in &self.b.layers[..self.first_layer()] {
            x = self.forward(layer, None, x).1;
        }
        Some(Read {
            x,
            n,
            goals,
            weight: l.weight,
        })
    }

    /// How surprised the model is by a lesson, and what to change about it.
    fn pass(&self, r: &Read, change: Option<&mut Learned>) -> f32 {
        let (b, d) = (self.b, self.b.dim);
        let mut x = r.x.clone();
        let mut kept = vec![];
        for (l, e) in b.layers[self.first_layer()..]
            .iter()
            .zip(&self.learned.layers)
        {
            let (k, out) = self.forward(l, Some(e), x);
            x = out;
            if change.is_some() {
                kept.push(k);
            }
        }
        let mut g = vec![0f32; r.n * d];
        let (words, mut loss) = (b.embed.rows, 0.0);
        // A few places at a time, for the scores of every word take room.
        for part in r.goals.chunks(16) {
            let mut y: Vec<f32> = part
                .iter()
                .flat_map(|p| x[p.0 * d..(p.0 + 1) * d].to_vec())
                .collect();
            y.chunks_exact_mut(d).for_each(|y| normal(y, &b.norm));
            let mut s = vec![0f32; part.len() * words];
            self.times(&b.embed, &y, &mut s);
            for (s, p) in s.chunks_exact_mut(words).zip(part) {
                let top = s.iter().copied().fold(f32::MIN, f32::max);
                s.iter_mut().for_each(|s| *s = exp(*s - top));
                let sum: f32 = s.iter().sum();
                let want = p.1 as usize % words;
                loss -= (s[want] / sum).max(1e-12).ln();
                let k = r.weight / (sum * r.goals.len() as f32);
                // What is nearly nothing is left out: most words by far.
                s.iter_mut()
                    .for_each(|s| *s = if *s < 1e-6 * sum { 0.0 } else { *s * k });
                s[want] -= r.weight / r.goals.len() as f32;
            }
            if change.is_some() {
                let mut gy = vec![0f32; y.len()];
                self.times_back(&b.embed, &s, &mut gy);
                for (gy, p) in gy.chunks_exact(d).zip(part) {
                    let at = p.0 * d..(p.0 + 1) * d;
                    normal_back(&x[at.clone()], &b.norm, gy, &mut g[at]);
                }
            }
        }
        if let Some(change) = change {
            let from = self.first_layer();
            for i in (0..kept.len()).rev() {
                g = self.backward(
                    &b.layers[from + i],
                    &self.learned.layers[i],
                    &mut change.layers[i],
                    &kept[i],
                    g,
                    i == 0,
                );
            }
        }
        loss / r.goals.len() as f32
    }

    /// One careful step (Adam) along the changes asked for.
    fn step(&mut self, change: &mut Learned, rate: f32) {
        self.steps += 1;
        let size: f32 = change
            .numbers()
            .map(|v| v.iter().map(|x| x * x).sum::<f32>())
            .sum::<f32>()
            .sqrt();
        let k = if size > 1.0 { 1.0 / size } else { 1.0 };
        let (c1, c2) = (
            1.0 - 0.9f32.powi(self.steps),
            1.0 - 0.99f32.powi(self.steps),
        );
        for (((w, g), m), v) in self
            .learned
            .numbers()
            .zip(change.numbers())
            .zip(self.first.numbers())
            .zip(self.second.numbers())
        {
            for (((w, g), m), v) in w.iter_mut().zip(g).zip(m).zip(v) {
                let g = *g * k;
                *m = 0.9 * *m + 0.1 * g;
                *v = 0.99 * *v + 0.01 * g * g;
                *w -= rate * (*m / c1 / ((*v / c2).sqrt() + 1e-6) + 0.01 * *w);
            }
        }
    }

    /// Take lessons through the layers that don't learn. `tell` hears how many
    /// are done and returns whether to go on.
    pub fn prepare(
        &self,
        lessons: &[Lesson],
        tell: &mut dyn FnMut(usize) -> bool,
    ) -> Option<Vec<Read>> {
        let mut out = vec![];
        for (i, l) in lessons.iter().enumerate() {
            out.extend(self.read(l));
            if !tell(i + 1) {
                return None;
            }
        }
        Some(out)
    }

    /// Learn from lessons, going over them `rounds` times. `tell` hears how far
    /// it is, from 0 to 1, and how surprised the model still was; it returns
    /// whether to go on.
    pub fn learn(
        &mut self,
        reads: &[Read],
        rounds: usize,
        rate: f32,
        tell: &mut dyn FnMut(f32, f32) -> bool,
    ) -> bool {
        let all = reads.len() * rounds;
        let mut order: Vec<usize> = (0..reads.len()).collect();
        let mut seed = 77u64;
        for n in 0..all {
            let k = n % reads.len();
            if k == 0 {
                for i in (1..order.len()).rev() {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    order.swap(i, (seed >> 33) as usize % (i + 1));
                }
            }
            let mut change = self.learned.clone();
            change.numbers().for_each(|v| v.fill(0.0));
            let loss = self.pass(&reads[order[k]], Some(&mut change));
            let t = n as f32 / all as f32;
            self.step(
                &mut change,
                rate * (1.0 - 0.9 * t) * (n as f32 + 1.0).min(8.0) / 8.0,
            );
            if !tell((n + 1) as f32 / all as f32, loss) {
                return false;
            }
        }
        self.learned.lessons += reads.len() as u32;
        true
    }

    /// How surprised it is by lessons on average, without learning from them.
    pub fn surprise(&self, reads: &[Read]) -> f32 {
        let sum: f32 = reads.iter().map(|r| self.pass(r, None)).sum();
        sum / reads.len().max(1) as f32
    }

    pub fn done(self) -> Arc<Learned> {
        Arc::new(self.learned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brain::tests::tiny;
    use crate::brain::Memory;

    fn lesson(ids: &[u32], from: usize) -> Lesson {
        Lesson {
            ids: ids.to_vec(),
            mine: (0..ids.len()).map(|i| i >= from).collect(),
            weight: 1.0,
        }
    }

    #[test]
    fn going_backwards_agrees_with_small_nudges() {
        let b = tiny();
        let mut l = Learned::new(&b, 2);
        // With nothing in `b`, half of the changes would be zero.
        let mut seed = 3u32;
        for v in l.numbers() {
            for x in v.iter_mut() {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *x += ((seed >> 8) as f32 / (1 << 24) as f32 - 0.5) * 0.2;
            }
        }
        let mut t = Trainer::new(&b, l);
        t.exact = true;
        let r = t.read(&lesson(&[5, 9, 2, 40, 7, 7, 31, 12], 3)).unwrap();
        let mut change = t.learned.clone();
        change.numbers().for_each(|v| v.fill(0.0));
        t.pass(&r, Some(&mut change));
        let count = change.numbers().count();
        let (mut checked, mut far) = (0, 0);
        for i in 0..count {
            let len = t.learned.numbers().nth(i).unwrap().len();
            // The largest change in each, where noise matters least, and others.
            let biggest = change
                .numbers()
                .nth(i)
                .unwrap()
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.abs().total_cmp(&b.1.abs()))
                .unwrap()
                .0;
            for j in [biggest, len / 3, len - 1] {
                let want = change.numbers().nth(i).unwrap()[j];
                let was = t.learned.numbers().nth(i).unwrap()[j];
                let e = 1e-2;
                t.learned.numbers().nth(i).unwrap()[j] = was + e;
                let up = t.pass(&r, None);
                t.learned.numbers().nth(i).unwrap()[j] = was - e;
                let down = t.pass(&r, None);
                t.learned.numbers().nth(i).unwrap()[j] = was;
                let got = (up - down) / (2.0 * e);
                checked += 1;
                if (got - want).abs() > 0.06 * want.abs().max(got.abs()) + 4e-4 {
                    far += 1;
                    println!("{i} {j}: nudged {got}, worked out {want}");
                }
            }
        }
        assert!(checked >= 48 && far == 0, "{far} of {checked} are far off");
    }

    #[test]
    fn it_learns_what_it_is_taught_and_can_forget_it() {
        let b = tiny();
        let ask = [3u32, 14, 15, 9, 26, 5];
        let say = [35u32, 8, 9, 7];
        let all: Vec<u32> = ask.iter().chain(&say).copied().collect();
        let says = |b: &Brain| {
            let (mut mem, mut out) = (Memory::default(), vec![]);
            let mut s = b.hear(&mut mem, &ask, &|| true).unwrap();
            for _ in 0..say.len() {
                let id = s
                    .iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .unwrap()
                    .0 as u32;
                out.push(id);
                s = b.next(&mut mem, id).unwrap();
            }
            out
        };
        let before = says(&b);
        assert_ne!(before, say);
        let mut t = Trainer::new(&b, Learned::new(&b, 2));
        let reads = t
            .prepare(&[lesson(&all, ask.len())], &mut |_| true)
            .unwrap();
        let first = t.surprise(&reads);
        assert!(t.learn(&reads, 150, 2e-2, &mut |_, _| true));
        let last = t.surprise(&reads);
        assert!(last < first / 4.0, "{first} {last}");
        let l = t.done();
        // It survives being saved, and works the same in conversation.
        let back = Learned::read(&l.write(), &b).unwrap();
        assert_eq!(back, *l);
        b.set_learned(Some(Arc::new(back)));
        assert_eq!(says(&b), say);
        b.set_learned(None);
        assert_eq!(says(&b), before);
        for n in [0, 7, 12, 40, l.write().len() - 1] {
            assert!(Learned::read(&l.write()[..n], &b).is_none());
        }
        // Stopping half-way is fine.
        let mut t = Trainer::new(&b, Learned::new(&b, 1));
        let reads = t.prepare(&[lesson(&all, 2)], &mut |_| true).unwrap();
        assert!(!t.learn(&reads, 50, 1e-2, &mut |p, _| p < 0.6));
        assert!(t.prepare(&[lesson(&all, 2)], &mut |_| false).is_none());
    }
}
