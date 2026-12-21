//! Running the model: a small transformer, one token at a time.
//!
//! Weights are stored as signed bytes with a scale for each row, and widened to
//! floats when read. At this size that is simpler than arithmetic on bytes, and
//! fast enough.

use repx_core::Json;

/// The longest conversation the model was taught on.
pub const MAX_TOKENS: usize = 336;

struct Matrix {
    rows: usize,
    cols: usize,
    w: Vec<f32>,
}

struct Layer {
    q: Matrix,
    k: Matrix,
    v: Matrix,
    o: Matrix,
    up: Matrix,
    gate: Matrix,
    down: Matrix,
    n1: Vec<f32>,
    n2: Vec<f32>,
}

pub struct Engine {
    dim: usize,
    heads: usize,
    embed: Matrix,
    layers: Vec<Layer>,
    norm: Vec<f32>,
}

/// What has been read so far: the keys and values of every layer.
pub struct State {
    k: Vec<Vec<f32>>,
    v: Vec<Vec<f32>>,
    n: usize,
}

impl State {
    pub fn new(e: &Engine) -> State {
        State {
            k: vec![Vec::new(); e.layers.len()],
            v: vec![Vec::new(); e.layers.len()],
            n: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
}

/// Sums eight at a time, which the compiler turns into vector instructions.
fn dot(a: &[f32], b: &[f32]) -> f32 {
    let mut s = [0f32; 16];
    let (ca, cb) = (a.chunks_exact(16), b.chunks_exact(16));
    let tail: f32 = ca
        .remainder()
        .iter()
        .zip(cb.remainder())
        .map(|(x, y)| x * y)
        .sum();
    for (x, y) in ca.zip(cb) {
        for i in 0..16 {
            s[i] += x[i] * y[i];
        }
    }
    s.iter().sum::<f32>() + tail
}

impl Matrix {
    fn times(&self, x: &[f32]) -> Vec<f32> {
        self.w.chunks_exact(self.cols).map(|r| dot(r, x)).collect()
    }
}

fn normal(x: &[f32], scale: &[f32]) -> Vec<f32> {
    let mean = x.iter().map(|v| v * v).sum::<f32>() / x.len() as f32;
    let k = 1.0 / (mean + 1e-6).sqrt();
    x.iter().zip(scale).map(|(v, s)| v * k * s).collect()
}

/// Turn pairs of values by an angle that depends on the position.
fn rotate(x: &mut [f32], at: usize) {
    let n = x.len();
    for i in (0..n).step_by(2) {
        let a = at as f32 / 10000f32.powf(i as f32 / n as f32);
        let (s, c) = a.sin_cos();
        (x[i], x[i + 1]) = (x[i] * c - x[i + 1] * s, x[i] * s + x[i + 1] * c);
    }
}

impl Engine {
    pub(crate) fn read(bytes: &[u8]) -> Option<(Engine, Json)> {
        let rest = bytes.strip_prefix(b"REPXSLM1")?;
        let n = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let head =
            Json::parse(std::str::from_utf8(rest.get(4..4usize.checked_add(n)?)?).ok()?).ok()?;
        let mut data = &rest[4 + n..];
        let size = |k: &str| head.get(k).and_then(Json::as_u64).map(|v| v as usize);
        let (dim, layers, heads, inner) = (
            size("dim")?,
            size("layers")?,
            size("heads")?,
            size("inner")?,
        );
        if !(1..=4096).contains(&dim)
            || !(1..=64).contains(&layers)
            || heads == 0
            || dim % (heads * 2) != 0
            || inner > 16384
        {
            return None;
        }
        let mut found = std::collections::HashMap::new();
        for t in head.get("tensors")?.as_array()? {
            let t = t.as_array()?;
            let shape: Vec<usize> = t
                .get(2)?
                .as_array()?
                .iter()
                .filter_map(|n| n.as_u64().map(|n| n as usize))
                .collect();
            let mut take = |n: usize| {
                let (a, b) = (data.get(..n)?, data.get(n..)?);
                data = b;
                Some(a)
            };
            let floats = |b: &[u8]| -> Vec<f32> {
                b.chunks_exact(4)
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect()
            };
            let m = match (t.get(1)?.as_str()?, &shape[..]) {
                ("f32", &[n]) => Matrix {
                    rows: 1,
                    cols: n,
                    w: floats(take(n.checked_mul(4)?)?),
                },
                ("i8", &[rows, cols]) if cols > 0 => {
                    let scale = floats(take(rows.checked_mul(4)?)?);
                    let raw = take(rows.checked_mul(cols)?)?;
                    let w = raw
                        .chunks_exact(cols)
                        .zip(&scale)
                        .flat_map(|(r, s)| r.iter().map(move |&b| b as i8 as f32 * s))
                        .collect();
                    Matrix { rows, cols, w }
                }
                _ => return None,
            };
            found.insert(t.first()?.as_str()?.to_string(), m);
        }
        let mut take = |name: String, rows: usize, cols: usize| {
            found
                .remove(&name)
                .filter(|m| (rows == 0 || m.rows == rows) && m.cols == cols)
        };
        let embed = take("embed".into(), 0, dim)?;
        let mut all = Vec::new();
        for i in 0..layers {
            all.push(Layer {
                q: take(format!("{i}.q"), dim, dim)?,
                k: take(format!("{i}.k"), dim, dim)?,
                v: take(format!("{i}.v"), dim, dim)?,
                o: take(format!("{i}.o"), dim, dim)?,
                up: take(format!("{i}.up"), inner, dim)?,
                gate: take(format!("{i}.gate"), inner, dim)?,
                down: take(format!("{i}.down"), dim, inner)?,
                n1: take(format!("{i}.n1"), 1, dim)?.w,
                n2: take(format!("{i}.n2"), 1, dim)?.w,
            });
        }
        let norm = take("norm".into(), 1, dim)?.w;
        Some((
            Engine {
                dim,
                heads,
                embed,
                layers: all,
                norm,
            },
            head,
        ))
    }

    pub fn vocabulary(&self) -> usize {
        self.embed.rows
    }

    /// Read one token and score every token that could come next.
    pub fn step(&self, st: &mut State, token: u32) -> Vec<f32> {
        let (d, size) = (self.dim, self.dim / self.heads);
        let at = token as usize % self.embed.rows * d;
        let mut x = self.embed.w[at..at + d].to_vec();
        for (l, layer) in self.layers.iter().enumerate() {
            let h = normal(&x, &layer.n1);
            let (mut q, mut k, v) = (layer.q.times(&h), layer.k.times(&h), layer.v.times(&h));
            for part in q.chunks_exact_mut(size).chain(k.chunks_exact_mut(size)) {
                rotate(part, st.n);
            }
            st.k[l].extend(&k);
            st.v[l].extend(&v);
            let mut mixed = vec![0f32; d];
            for a in (0..d).step_by(size) {
                let q = &q[a..a + size];
                let mut w: Vec<f32> = st.k[l]
                    .chunks_exact(d)
                    .map(|k| dot(q, &k[a..a + size]) / (size as f32).sqrt())
                    .collect();
                let top = w.iter().copied().fold(f32::MIN, f32::max);
                let mut sum = 0.0;
                for v in &mut w {
                    *v = (*v - top).exp();
                    sum += *v;
                }
                for (w, v) in w.iter().zip(st.v[l].chunks_exact(d)) {
                    let w = w / sum;
                    for (m, v) in mixed[a..a + size].iter_mut().zip(&v[a..a + size]) {
                        *m += w * v;
                    }
                }
            }
            for (x, y) in x.iter_mut().zip(layer.o.times(&mixed)) {
                *x += y;
            }
            let h = normal(&x, &layer.n2);
            let mut up = layer.up.times(&h);
            for (u, g) in up.iter_mut().zip(layer.gate.times(&h)) {
                *u *= g / (1.0 + (-g).exp());
            }
            for (x, y) in x.iter_mut().zip(layer.down.times(&up)) {
                *x += y;
            }
        }
        st.n += 1;
        self.embed.times(&normal(&x, &self.norm))
    }
}
