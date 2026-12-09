//! The transformer: decoder-only, pre-norm, grouped-query attention with
//! rotary positions, SwiGLU feed-forward or a mixture of experts.
//!
//! Supported families (by `general.architecture`): `llama` (Llama 2/3,
//! Mistral, SmolLM2), `qwen2`/`qwen2.5` (attention biases), `qwen3` (per-head
//! Q/K norms) and `qwen3moe` (Qwen3 MoE, e.g. Qwen3-Coder-30B-A3B: 128
//! experts, 8 routed per token).
//!
//! Tokens go through in batches: each weight row is read once and dotted
//! with every token of the batch, which is what makes prompt processing
//! fast. Generation is the batch-of-one case of the same code.

use crate::clock::Instant;
use crate::gguf::{err, Error, Gguf, TensorInfo};
use crate::pool::{Pool, SyncPtr};
use crate::quant::{
    can_unpack, dequant_row, dot_row, dot_unpacked, fdot, unpack_row, Act, GgmlType, Unpacked,
};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Cumulative nanoseconds per phase: [qkv, attention, out-proj, ffn/moe, logits].
pub static PROFILE: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];

fn tick(i: usize, t: &mut Instant) {
    let now = Instant::now();
    PROFILE[i].fetch_add(now.since(*t).as_nanos() as u64, Relaxed);
    *t = now;
}

/// A (possibly 3-D, per-expert) weight matrix inside the mapped file.
#[derive(Clone, Copy, Debug)]
pub struct Mat {
    pub ty: GgmlType,
    off: usize,
    pub rows: usize,
    pub cols: usize,
    row_bytes: usize,
    pub experts: usize,
}

impl Mat {
    fn new(t: &TensorInfo) -> Mat {
        let cols = t.dims[0] as usize;
        Mat {
            ty: t.ty,
            off: t.offset,
            rows: t.dims.get(1).copied().unwrap_or(1) as usize,
            cols,
            row_bytes: t.ty.row_bytes(cols),
            experts: t.dims.get(2).copied().unwrap_or(1) as usize,
        }
    }

    #[inline]
    fn row<'a>(&self, b: &'a [u8], expert: usize, r: usize) -> &'a [u8] {
        let o = self.off + (expert * self.rows + r) * self.row_bytes;
        &b[o..o + self.row_bytes]
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub arch: String,
    pub name: String,
    pub n_vocab: usize,
    pub n_embd: usize,
    pub n_layer: usize,
    pub n_head: usize,
    pub n_kv: usize,
    pub head_dim: usize,
    pub n_ff: usize,
    pub ctx_train: usize,
    pub eps: f32,
    pub rope_base: f32,
    pub rope_dim: usize,
    pub rope_neox: bool,
    pub n_expert: usize,
    pub n_expert_used: usize,
    pub norm_topk: bool,
    /// Total parameters (sum of tensor elements).
    pub params: u64,
    /// Parameters used per token (MoE: the routed experts only).
    pub active_params: u64,
    /// Quantization label, e.g. "Q4_K_M".
    pub quant: String,
}

enum Ffn {
    Dense {
        gate: Mat,
        up: Mat,
        down: Mat,
    },
    Moe {
        router: Mat,
        gate: Mat,
        up: Mat,
        down: Mat,
    },
}

struct Layer {
    attn_norm: Vec<f32>,
    wq: Mat,
    wk: Mat,
    wv: Mat,
    wo: Mat,
    bq: Option<Vec<f32>>,
    bk: Option<Vec<f32>>,
    bv: Option<Vec<f32>>,
    q_norm: Option<Vec<f32>>,
    k_norm: Option<Vec<f32>>,
    ffn_norm: Vec<f32>,
    ffn: Ffn,
}

pub struct Model {
    pub gguf: Gguf,
    pub cfg: Config,
    tok_embd: Mat,
    layers: Vec<Layer>,
    out_norm: Vec<f32>,
    output: Mat,
    inv_freq: Vec<f32>,
    pub pool: Pool,
}

/// `general.file_type` → the usual quantization label.
pub fn file_type_name(ft: u64) -> Option<&'static str> {
    Some(match ft {
        0 => "F32",
        1 => "F16",
        2 => "Q4_0",
        3 => "Q4_1",
        7 => "Q8_0",
        8 => "Q5_0",
        9 => "Q5_1",
        12 => "Q3_K_M",
        14 => "Q4_K_S",
        15 => "Q4_K_M",
        16 => "Q5_K_S",
        17 => "Q5_K_M",
        18 => "Q6_K",
        32 => "BF16",
        _ => return None,
    })
}

impl Model {
    /// Build the model over a parsed file. `threads` includes the caller.
    pub fn load(g: Gguf, threads: usize) -> Result<Model, Error> {
        let arch = g
            .get_str("general.architecture")
            .ok_or_else(|| Error("GGUF has no general.architecture".into()))?
            .to_string();
        let rope_neox = match arch.as_str() {
            "llama" => false,
            "qwen2" | "qwen3" | "qwen3moe" => true,
            other => {
                return err(format!(
                    "architecture '{other}' is not supported yet (remX runs llama, qwen2, qwen3, qwen3moe)"
                ))
            }
        };
        let key = |k: &str| format!("{arch}.{k}");
        let need = |k: &str| {
            g.get_u64(&key(k))
                .map(|v| v as usize)
                .ok_or_else(|| Error(format!("GGUF is missing {}", key(k))))
        };
        let n_embd = need("embedding_length")?;
        let n_layer = need("block_count")?;
        let n_head = need("attention.head_count")?;
        let n_kv = g
            .get_u64(&key("attention.head_count_kv"))
            .map_or(n_head, |v| v as usize);
        if n_head == 0 || n_kv == 0 || n_head % n_kv != 0 || n_layer == 0 || n_layer > 1024 {
            return err(format!(
                "inconsistent shape: {n_layer} layers, {n_head} heads, {n_kv} KV heads"
            ));
        }
        let head_dim = g
            .get_u64(&key("attention.key_length"))
            .map_or(n_embd / n_head, |v| v as usize);
        let tensor = |name: String| {
            g.tensor(&name)
                .ok_or_else(|| Error(format!("GGUF is missing tensor {name}")))
        };
        let mat = |name: String, rows: usize, cols: usize| -> Result<Mat, Error> {
            let t = tensor(name.clone())?;
            let m = Mat::new(t);
            if m.rows != rows || m.cols != cols {
                return err(format!(
                    "{name}: shape {}x{} (expected {rows}x{cols})",
                    m.rows, m.cols
                ));
            }
            Ok(m)
        };
        let vec = |name: String, n: usize| -> Result<Vec<f32>, Error> {
            let t = tensor(name.clone())?;
            if t.elements() as usize != n {
                return err(format!("{name}: {} values (expected {n})", t.elements()));
            }
            Ok(g.f32s(t))
        };
        let opt_vec = |name: String, n: usize| -> Result<Option<Vec<f32>>, Error> {
            if g.tensor(&name).is_some() {
                vec(name, n).map(Some)
            } else {
                Ok(None)
            }
        };

        let embd_t = tensor("token_embd.weight".into())?;
        let tok_embd = Mat::new(embd_t);
        let n_vocab = tok_embd.rows;
        if tok_embd.cols != n_embd {
            return err("token_embd.weight width does not match embedding_length");
        }
        let output = match g.tensor("output.weight") {
            Some(t) => mat("output.weight".into(), n_vocab, n_embd).map(|_| Mat::new(t))?,
            None => tok_embd, // tied embeddings
        };
        let n_expert = g.get_u64(&key("expert_count")).unwrap_or(0) as usize;
        let n_expert_used = g.get_u64(&key("expert_used_count")).unwrap_or(0) as usize;
        if n_expert > 0
            && g.get_u64(&key("expert_gating_func"))
                .is_some_and(|f| f != 1)
        {
            return err("only softmax expert gating is supported");
        }
        let norm_topk = g
            .get(&key("expert_weights_norm"))
            .and_then(|v| v.as_bool())
            .unwrap_or(arch == "qwen3moe");
        let q_dim = n_head * head_dim;
        let kv_dim = n_kv * head_dim;
        let mut layers = Vec::with_capacity(n_layer);
        let mut n_ff = g.get_u64(&key("feed_forward_length")).unwrap_or(0) as usize;
        for i in 0..n_layer {
            let b = |s: &str| format!("blk.{i}.{s}");
            let ffn = if n_expert > 0 {
                let gate = Mat::new(tensor(b("ffn_gate_exps.weight"))?);
                let up = Mat::new(tensor(b("ffn_up_exps.weight"))?);
                let down = Mat::new(tensor(b("ffn_down_exps.weight"))?);
                let router = mat(b("ffn_gate_inp.weight"), n_expert, n_embd)?;
                if gate.cols != n_embd
                    || gate.experts != n_expert
                    || up.rows != gate.rows
                    || down.cols != gate.rows
                    || down.rows != n_embd
                    || up.experts != n_expert
                    || down.experts != n_expert
                {
                    return err(format!("blk.{i}: expert tensor shapes are inconsistent"));
                }
                n_ff = gate.rows;
                Ffn::Moe {
                    router,
                    gate,
                    up,
                    down,
                }
            } else {
                let gate = Mat::new(tensor(b("ffn_gate.weight"))?);
                if gate.cols != n_embd {
                    return err(format!("blk.{i}.ffn_gate: width {}", gate.cols));
                }
                n_ff = gate.rows;
                Ffn::Dense {
                    gate,
                    up: mat(b("ffn_up.weight"), n_ff, n_embd)?,
                    down: mat(b("ffn_down.weight"), n_embd, n_ff)?,
                }
            };
            layers.push(Layer {
                attn_norm: vec(b("attn_norm.weight"), n_embd)?,
                wq: mat(b("attn_q.weight"), q_dim, n_embd)?,
                wk: mat(b("attn_k.weight"), kv_dim, n_embd)?,
                wv: mat(b("attn_v.weight"), kv_dim, n_embd)?,
                wo: mat(b("attn_output.weight"), n_embd, q_dim)?,
                bq: opt_vec(b("attn_q.bias"), q_dim)?,
                bk: opt_vec(b("attn_k.bias"), kv_dim)?,
                bv: opt_vec(b("attn_v.bias"), kv_dim)?,
                q_norm: opt_vec(b("attn_q_norm.weight"), head_dim)?,
                k_norm: opt_vec(b("attn_k_norm.weight"), head_dim)?,
                ffn_norm: vec(b("ffn_norm.weight"), n_embd)?,
                ffn,
            });
        }
        let rope_dim = g
            .get_u64(&key("rope.dimension_count"))
            .map_or(head_dim, |v| v as usize)
            .min(head_dim);
        let rope_base = g.get_f64(&key("rope.freq_base")).unwrap_or(10000.0) as f32;
        let factors = match g.tensor("rope_freqs.weight") {
            Some(t) if t.elements() as usize == rope_dim / 2 => Some(g.f32s(t)),
            _ => None,
        };
        let inv_freq = (0..rope_dim / 2)
            .map(|i| {
                let f = rope_base.powf(-(2.0 * i as f32) / rope_dim as f32);
                factors.as_ref().map_or(f, |ff| f / ff[i])
            })
            .collect();
        let params: u64 = g.tensors.iter().map(|t| t.elements()).sum();
        let active_params = if n_expert > 0 {
            let exp: u64 = g
                .tensors
                .iter()
                .filter(|t| t.name.contains("_exps."))
                .map(|t| t.elements())
                .sum();
            params - exp + exp / n_expert as u64 * n_expert_used as u64
        } else {
            params
        };
        let quant = g
            .get_u64("general.file_type")
            .and_then(file_type_name)
            .map(str::to_string)
            .unwrap_or_else(|| layers[0].wq.ty.name().to_string());
        let cfg = Config {
            name: g
                .get_str("general.name")
                .or(g.get_str("general.basename"))
                .unwrap_or(&arch)
                .to_string(),
            arch: arch.clone(),
            n_vocab,
            n_embd,
            n_layer,
            n_head,
            n_kv,
            head_dim,
            n_ff,
            ctx_train: g.get_u64(&key("context_length")).unwrap_or(4096) as usize,
            eps: g
                .get_f64(&key("attention.layer_norm_rms_epsilon"))
                .unwrap_or(1e-6) as f32,
            rope_base,
            rope_dim,
            rope_neox,
            n_expert,
            n_expert_used,
            norm_topk,
            params,
            active_params,
            quant,
        };
        Ok(Model {
            out_norm: vec("output_norm.weight".into(), n_embd)?,
            tok_embd,
            layers,
            output,
            inv_freq,
            pool: Pool::new(threads),
            cfg,
            gguf: g,
        })
    }

    pub fn session(&self, ctx: usize, max_batch: usize) -> Session {
        Session::new(
            &self.cfg,
            ctx.min(self.cfg.ctx_train).max(1),
            max_batch.max(1),
        )
    }

    fn bytes(&self) -> &[u8] {
        &self.gguf.bytes
    }

    /// out[b·rows + r] = W_e[r] · xs[b], parallel over row chunks; each
    /// weight row is fetched once for the whole batch.
    fn matmul(&self, w: &Mat, e: usize, xs: &[Act], out: &mut [f32]) {
        let (rows, data) = (w.rows, self.bytes());
        let p = SyncPtr(out.as_mut_ptr());
        let chunk = (rows / (self.pool.threads() * 8)).clamp(4, 256);
        let unpack = xs.len() > 1 && can_unpack(w.ty);
        self.pool.run(rows.div_ceil(chunk), &|t| {
            let p = &p;
            let mut u = Unpacked::default();
            for r in t * chunk..((t + 1) * chunk).min(rows) {
                let row = w.row(data, e, r);
                if unpack {
                    // Decode the row once, dot it with every token.
                    unpack_row(w.ty, row, &mut u);
                }
                for (b, x) in xs.iter().enumerate() {
                    let v = if unpack {
                        dot_unpacked(&u, x)
                    } else {
                        dot_row(w.ty, row, x)
                    };
                    // SAFETY: (b, r) pairs are disjoint across tasks.
                    unsafe { *p.0.add(b * rows + r) = v };
                }
            }
        });
    }

    /// Run `tokens` at positions `pos..`; returns logits for the last one
    /// when `logits` is set (in `s.logits`).
    pub fn forward(
        &self,
        s: &mut Session,
        tokens: &[u32],
        pos: usize,
        logits: bool,
    ) -> Result<(), Error> {
        let c = &self.cfg;
        let nb = tokens.len();
        if nb == 0 || nb > s.max_batch {
            return err(format!("batch of {nb} (max {})", s.max_batch));
        }
        if pos + nb > s.ctx {
            return err(format!(
                "context full: {} tokens (window {}; raise --ctx)",
                pos + nb,
                s.ctx
            ));
        }
        if let Some(&t) = tokens.iter().find(|&&t| t as usize >= c.n_vocab) {
            return err(format!("token {t} is outside the vocabulary"));
        }
        let (d, hd, q_dim, kv_dim) = (
            c.n_embd,
            c.head_dim,
            c.n_head * c.head_dim,
            c.n_kv * c.head_dim,
        );
        let data = self.bytes();
        for (b, &t) in tokens.iter().enumerate() {
            dequant_row(
                self.tok_embd.ty,
                self.tok_embd.row(data, 0, t as usize),
                &mut s.x[b * d..(b + 1) * d],
            );
        }
        let mut tk = Instant::now();
        for (li, l) in self.layers.iter().enumerate() {
            // ---- attention ----
            for b in 0..nb {
                rmsnorm(
                    &mut s.xs[b].f,
                    &s.x[b * d..(b + 1) * d],
                    &l.attn_norm,
                    c.eps,
                );
                s.xs[b].touch();
                for w in [&l.wq, &l.wk, &l.wv] {
                    s.xs[b].prepare(w.ty);
                }
            }
            self.matmul(&l.wq, 0, &s.xs[..nb], &mut s.q[..nb * q_dim]);
            self.matmul(&l.wk, 0, &s.xs[..nb], &mut s.k[..nb * kv_dim]);
            self.matmul(&l.wv, 0, &s.xs[..nb], &mut s.v[..nb * kv_dim]);
            for b in 0..nb {
                let q = &mut s.q[b * q_dim..(b + 1) * q_dim];
                let k = &mut s.k[b * kv_dim..(b + 1) * kv_dim];
                let v = &mut s.v[b * kv_dim..(b + 1) * kv_dim];
                add(q, l.bq.as_deref());
                add(k, l.bk.as_deref());
                add(v, l.bv.as_deref());
                if let Some(w) = &l.q_norm {
                    q.chunks_mut(hd).for_each(|h| rmsnorm_inplace(h, w, c.eps));
                }
                if let Some(w) = &l.k_norm {
                    k.chunks_mut(hd).for_each(|h| rmsnorm_inplace(h, w, c.eps));
                }
                let p = pos + b;
                q.chunks_mut(hd).for_each(|h| self.rope(h, p));
                k.chunks_mut(hd).for_each(|h| self.rope(h, p));
                s.kc[li][p * kv_dim..(p + 1) * kv_dim].copy_from_slice(k);
                s.vc[li][p * kv_dim..(p + 1) * kv_dim].copy_from_slice(v);
            }
            tick(0, &mut tk);
            self.attention(s, li, nb, pos);
            tick(1, &mut tk);
            for attention in &mut s.att[..nb] {
                attention.touch();
                attention.prepare(l.wo.ty);
            }
            self.matmul(&l.wo, 0, &s.att[..nb], &mut s.tmp[..nb * d]);
            for (x, t) in s.x[..nb * d].iter_mut().zip(&s.tmp[..nb * d]) {
                *x += t;
            }
            tick(2, &mut tk);
            // ---- feed-forward ----
            for b in 0..nb {
                rmsnorm(&mut s.xs[b].f, &s.x[b * d..(b + 1) * d], &l.ffn_norm, c.eps);
                s.xs[b].touch();
            }
            match &l.ffn {
                Ffn::Dense { gate, up, down } => {
                    let f = gate.rows;
                    for input in &mut s.xs[..nb] {
                        input.prepare(gate.ty);
                        input.prepare(up.ty);
                    }
                    self.matmul(gate, 0, &s.xs[..nb], &mut s.g[..nb * f]);
                    self.matmul(up, 0, &s.xs[..nb], &mut s.u[..nb * f]);
                    for b in 0..nb {
                        let h = &mut s.hs[b];
                        h.f.resize(f, 0.0);
                        for i in 0..f {
                            h.f[i] = silu(s.g[b * f + i]) * s.u[b * f + i];
                        }
                        h.touch();
                        h.prepare(down.ty);
                    }
                    self.matmul(down, 0, &s.hs[..nb], &mut s.tmp[..nb * d]);
                }
                Ffn::Moe {
                    router,
                    gate,
                    up,
                    down,
                } => self.moe(s, nb, router, gate, up, down),
            }
            for (x, t) in s.x[..nb * d].iter_mut().zip(&s.tmp[..nb * d]) {
                *x += t;
            }
            tick(3, &mut tk);
        }
        let start = s.tokens.len().min(pos);
        s.tokens.truncate(start);
        s.tokens.extend_from_slice(tokens);
        if logits {
            let last = nb - 1;
            let mut x = Act::new(d);
            rmsnorm(
                &mut x.f,
                &s.x[last * d..(last + 1) * d],
                &self.out_norm,
                c.eps,
            );
            x.touch();
            x.prepare(self.output.ty);
            self.matmul(&self.output, 0, std::slice::from_ref(&x), &mut s.logits);
            tick(4, &mut tk);
        }
        Ok(())
    }

    fn rope(&self, h: &mut [f32], pos: usize) {
        let half = self.cfg.rope_dim / 2;
        for (i, &f) in self.inv_freq.iter().enumerate() {
            let (sin, cos) = (pos as f32 * f).sin_cos();
            let (a, b) = if self.cfg.rope_neox {
                (i, i + half)
            } else {
                (2 * i, 2 * i + 1)
            };
            let (x0, x1) = (h[a], h[b]);
            h[a] = x0 * cos - x1 * sin;
            h[b] = x0 * sin + x1 * cos;
        }
    }

    /// Causal attention for every (token, head) of the batch, in parallel.
    fn attention(&self, s: &mut Session, li: usize, nb: usize, pos: usize) {
        let c = &self.cfg;
        let (hd, q_dim, kv_dim) = (c.head_dim, c.n_head * c.head_dim, c.n_kv * c.head_dim);
        let group = c.n_head / c.n_kv;
        let scale = 1.0 / (hd as f32).sqrt();
        let (q, kc, vc) = (&s.q, &s.kc[li], &s.vc[li]);
        let outs: Vec<SyncPtr<f32>> = s.att[..nb]
            .iter_mut()
            .map(|a| SyncPtr(a.f.as_mut_ptr()))
            .collect();
        if group > 1 && nb * c.n_kv >= self.pool.threads() {
            // Prompt processing: the query heads sharing a KV head read each
            // key/value row once between them.
            self.pool.run(nb * c.n_kv, &|task| {
                let (b, g) = (task / c.n_kv, task % c.n_kv);
                let n = pos + b + 1;
                let mut sc = vec![0f32; group * n];
                for t in 0..n {
                    let krow = &kc[t * kv_dim + g * hd..t * kv_dim + (g + 1) * hd];
                    for j in 0..group {
                        let h = g * group + j;
                        sc[j * n + t] =
                            fdot(&q[b * q_dim + h * hd..b * q_dim + (h + 1) * hd], krow) * scale;
                    }
                }
                for j in 0..group {
                    softmax(&mut sc[j * n..(j + 1) * n]);
                }
                let mut acc = vec![0f32; group * hd];
                for t in 0..n {
                    let vrow = &vc[t * kv_dim + g * hd..t * kv_dim + (g + 1) * hd];
                    for j in 0..group {
                        let w = sc[j * n + t];
                        for (a, v) in acc[j * hd..(j + 1) * hd].iter_mut().zip(vrow) {
                            *a += w * v;
                        }
                    }
                }
                // SAFETY: each (b, g) task writes the contiguous slice of
                // att[b] holding heads g·group .. (g+1)·group.
                let out = unsafe {
                    std::slice::from_raw_parts_mut(outs[b].0.add(g * group * hd), group * hd)
                };
                out.copy_from_slice(&acc);
            });
            return;
        }
        self.pool.run(nb * c.n_head, &|task| {
            let (b, h) = (task / c.n_head, task % c.n_head);
            let p = pos + b;
            let qh = &q[b * q_dim + h * hd..b * q_dim + (h + 1) * hd];
            let kvh = h / group;
            let mut sc: Vec<f32> = (0..=p)
                .map(|t| fdot(qh, &kc[t * kv_dim + kvh * hd..t * kv_dim + (kvh + 1) * hd]) * scale)
                .collect();
            softmax(&mut sc);
            let mut acc = vec![0f32; hd];
            for (t, &w) in sc.iter().enumerate() {
                let vrow = &vc[t * kv_dim + kvh * hd..t * kv_dim + (kvh + 1) * hd];
                for (a, v) in acc.iter_mut().zip(vrow) {
                    *a += w * v;
                }
            }
            // SAFETY: each (b, h) task writes its own head slice of att[b].
            let out = unsafe { std::slice::from_raw_parts_mut(outs[b].0.add(h * hd), hd) };
            out.copy_from_slice(&acc);
        });
    }

    /// Mixture of experts: route each token to its top-k experts, run each
    /// selected expert once over all the tokens that chose it.
    fn moe(&self, s: &mut Session, nb: usize, router: &Mat, gate: &Mat, up: &Mat, down: &Mat) {
        let c = &self.cfg;
        let (d, k, f) = (c.n_embd, c.n_expert_used, gate.rows);
        for input in &mut s.xs[..nb] {
            input.prepare(router.ty);
            input.prepare(gate.ty);
            input.prepare(up.ty);
        }
        let mut logits = vec![0f32; nb * c.n_expert];
        self.matmul(router, 0, &s.xs[..nb], &mut logits);
        // (token, slot) → (expert, weight)
        let mut route = Vec::with_capacity(nb * k);
        for b in 0..nb {
            let lg = &mut logits[b * c.n_expert..(b + 1) * c.n_expert];
            softmax(lg);
            let mut idx: Vec<usize> = (0..c.n_expert).collect();
            idx.sort_by(|&x, &y| lg[y].total_cmp(&lg[x]).then(x.cmp(&y)));
            let top = &idx[..k];
            let sum: f32 = top.iter().map(|&e| lg[e]).sum();
            for &e in top {
                let w = if c.norm_topk { lg[e] / sum } else { lg[e] };
                route.push((e, w));
            }
        }
        // Group slots by expert.
        let mut by_expert: Vec<Vec<usize>> = vec![Vec::new(); c.n_expert];
        for (slot, &(e, _)) in route.iter().enumerate() {
            by_expert[e].push(slot);
        }
        let active: Vec<usize> = (0..c.n_expert)
            .filter(|&e| !by_expert[e].is_empty())
            .collect();
        let data = self.bytes();
        let slots = nb * k;
        s.g.resize(slots * f, 0.0);
        s.u.resize(slots * f, 0.0);
        // gate + up: tasks over (expert, row chunk).
        let chunk = 32usize;
        let per = f.div_ceil(chunk);
        {
            let (gp, upp) = (SyncPtr(s.g.as_mut_ptr()), SyncPtr(s.u.as_mut_ptr()));
            let xs = &s.xs;
            let by = &by_expert;
            self.pool.run(active.len() * per * 2, &|t| {
                let (gp, upp) = (&gp, &upp);
                let which = t % 2;
                let t = t / 2;
                let e = active[t / per];
                let (w, out) = if which == 0 { (gate, gp) } else { (up, upp) };
                let r0 = (t % per) * chunk;
                let unpack = by[e].len() > 1 && can_unpack(w.ty);
                let mut u = Unpacked::default();
                for r in r0..(r0 + chunk).min(f) {
                    let row = w.row(data, e, r);
                    if unpack {
                        unpack_row(w.ty, row, &mut u);
                    }
                    for &slot in &by[e] {
                        let x = &xs[slot / k];
                        let v = if unpack {
                            dot_unpacked(&u, x)
                        } else {
                            dot_row(w.ty, row, x)
                        };
                        // SAFETY: (slot, r, matrix) is written by one task only.
                        unsafe { *out.0.add(slot * f + r) = v };
                    }
                }
            });
        }
        while s.hs.len() < slots {
            s.hs.push(Act::new(f));
        }
        for slot in 0..slots {
            let h = &mut s.hs[slot];
            h.f.resize(f, 0.0);
            for i in 0..f {
                h.f[i] = silu(s.g[slot * f + i]) * s.u[slot * f + i];
            }
            h.touch();
            h.prepare(down.ty);
        }
        let mut outs = vec![0f32; slots * d];
        {
            let op = SyncPtr(outs.as_mut_ptr());
            let hs = &s.hs;
            let by = &by_expert;
            let chunk = 64usize;
            let per = d.div_ceil(chunk);
            self.pool.run(active.len() * per, &|t| {
                let op = &op;
                let e = active[t / per];
                let r0 = (t % per) * chunk;
                let unpack = by[e].len() > 1 && can_unpack(down.ty);
                let mut u = Unpacked::default();
                for r in r0..(r0 + chunk).min(d) {
                    let row = down.row(data, e, r);
                    if unpack {
                        unpack_row(down.ty, row, &mut u);
                    }
                    for &slot in &by[e] {
                        let v = if unpack {
                            dot_unpacked(&u, &hs[slot])
                        } else {
                            dot_row(down.ty, row, &hs[slot])
                        };
                        // SAFETY: (slot, r) is written by one task only.
                        unsafe { *op.0.add(slot * d + r) = v };
                    }
                }
            });
        }
        s.tmp[..nb * d].fill(0.0);
        for (slot, &(_, w)) in route.iter().enumerate() {
            let b = slot / k;
            for (o, v) in s.tmp[b * d..(b + 1) * d]
                .iter_mut()
                .zip(&outs[slot * d..(slot + 1) * d])
            {
                *o += w * v;
            }
        }
    }
}

/// Per-conversation state: the KV cache and scratch buffers.
pub struct Session {
    pub ctx: usize,
    pub max_batch: usize,
    /// Tokens whose keys/values are in the cache, in order.
    pub tokens: Vec<u32>,
    pub logits: Vec<f32>,
    x: Vec<f32>,
    xs: Vec<Act>,
    q: Vec<f32>,
    k: Vec<f32>,
    v: Vec<f32>,
    att: Vec<Act>,
    tmp: Vec<f32>,
    g: Vec<f32>,
    u: Vec<f32>,
    hs: Vec<Act>,
    kc: Vec<Vec<f32>>,
    vc: Vec<Vec<f32>>,
}

impl Session {
    fn new(c: &Config, ctx: usize, nb: usize) -> Session {
        let (q_dim, kv_dim) = (c.n_head * c.head_dim, c.n_kv * c.head_dim);
        let ff = if c.n_expert > 0 {
            c.n_ff * c.n_expert_used
        } else {
            c.n_ff
        };
        Session {
            ctx,
            max_batch: nb,
            tokens: Vec::new(),
            logits: vec![0.0; c.n_vocab],
            x: vec![0.0; nb * c.n_embd],
            xs: (0..nb).map(|_| Act::new(c.n_embd)).collect(),
            q: vec![0.0; nb * q_dim],
            k: vec![0.0; nb * kv_dim],
            v: vec![0.0; nb * kv_dim],
            att: (0..nb).map(|_| Act::new(q_dim)).collect(),
            tmp: vec![0.0; nb * c.n_embd],
            g: vec![0.0; nb * ff],
            u: vec![0.0; nb * ff],
            hs: (0..nb).map(|_| Act::new(c.n_ff)).collect(),
            kc: (0..c.n_layer).map(|_| vec![0.0; ctx * kv_dim]).collect(),
            vc: (0..c.n_layer).map(|_| vec![0.0; ctx * kv_dim]).collect(),
        }
    }

    /// Bytes held by the KV cache.
    pub fn kv_bytes(&self) -> usize {
        self.kc.iter().chain(&self.vc).map(|v| v.len() * 4).sum()
    }
}

fn rmsnorm(out: &mut [f32], x: &[f32], w: &[f32], eps: f32) {
    let ss = x.iter().map(|v| v * v).sum::<f32>() / x.len() as f32;
    let k = 1.0 / (ss + eps).sqrt();
    for ((o, v), w) in out.iter_mut().zip(x).zip(w) {
        *o = v * k * w;
    }
}

fn rmsnorm_inplace(x: &mut [f32], w: &[f32], eps: f32) {
    let ss = x.iter().map(|v| v * v).sum::<f32>() / x.len() as f32;
    let k = 1.0 / (ss + eps).sqrt();
    for (v, w) in x.iter_mut().zip(w) {
        *v *= k * w;
    }
}

fn add(x: &mut [f32], b: Option<&[f32]>) {
    if let Some(b) = b {
        for (x, b) in x.iter_mut().zip(b) {
            *x += b;
        }
    }
}

#[inline]
fn silu(x: f32) -> f32 {
    x / (1.0 + (-x).exp())
}

pub(crate) fn softmax(x: &mut [f32]) {
    let m = x.iter().fold(f32::NEG_INFINITY, |a, &b| a.max(b));
    let mut sum = 0.0;
    for v in x.iter_mut() {
        *v = (*v - m).exp();
        sum += *v;
    }
    for v in x.iter_mut() {
        *v /= sum;
    }
}
