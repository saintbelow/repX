//! Token sampling: repetition penalty, temperature, top-k, top-p, min-p.

#[derive(Clone, Debug)]
pub struct SamplerCfg {
    /// 0 = greedy (always the most likely token).
    pub temperature: f32,
    pub top_k: usize,
    pub top_p: f32,
    pub min_p: f32,
    pub repeat_penalty: f32,
    pub repeat_last: usize,
    pub seed: u64,
}

impl Default for SamplerCfg {
    /// Qwen's recommended settings for its coder/instruct models.
    fn default() -> Self {
        SamplerCfg {
            temperature: 0.7,
            top_k: 20,
            top_p: 0.8,
            min_p: 0.0,
            repeat_penalty: 1.05,
            repeat_last: 64,
            seed: 0,
        }
    }
}

impl SamplerCfg {
    pub fn greedy() -> Self {
        SamplerCfg {
            temperature: 0.0,
            repeat_penalty: 1.0,
            ..SamplerCfg::default()
        }
    }
}

pub struct Sampler {
    pub cfg: SamplerCfg,
    state: u64,
}

impl Sampler {
    pub fn new(cfg: SamplerCfg) -> Sampler {
        let seed = if cfg.seed != 0 {
            cfg.seed
        } else {
            crate::clock::seed() | 1
        };
        Sampler { cfg, state: seed }
    }

    fn uniform(&mut self) -> f32 {
        // xorshift64*
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        let r = self.state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        (r >> 40) as f32 / (1u64 << 24) as f32
    }

    pub fn sample(&mut self, logits: &[f32], recent: &[u32]) -> u32 {
        let c = self.cfg.clone();
        let mut lg = logits.to_vec();
        if c.repeat_penalty != 1.0 {
            let from = recent.len().saturating_sub(c.repeat_last);
            let mut seen = std::collections::HashSet::new();
            for &t in &recent[from..] {
                if seen.insert(t) {
                    if let Some(v) = lg.get_mut(t as usize) {
                        *v = if *v > 0.0 {
                            *v / c.repeat_penalty
                        } else {
                            *v * c.repeat_penalty
                        };
                    }
                }
            }
        }
        if c.temperature <= 0.0 {
            return argmax(&lg);
        }
        let mut cand: Vec<(u32, f32)> =
            lg.iter().enumerate().map(|(i, &v)| (i as u32, v)).collect();
        if c.top_k > 0 && c.top_k < cand.len() {
            cand.select_nth_unstable_by(c.top_k - 1, |a, b| b.1.total_cmp(&a.1));
            cand.truncate(c.top_k);
        }
        cand.sort_by(|a, b| b.1.total_cmp(&a.1));
        let m = cand[0].1;
        let mut sum = 0.0;
        for x in cand.iter_mut() {
            x.1 = ((x.1 - m) / c.temperature).exp();
            sum += x.1;
        }
        for x in cand.iter_mut() {
            x.1 /= sum;
        }
        if c.min_p > 0.0 {
            let floor = cand[0].1 * c.min_p;
            cand.retain(|x| x.1 >= floor);
        }
        if c.top_p < 1.0 {
            let mut acc = 0.0;
            let mut keep = cand.len();
            for (i, x) in cand.iter().enumerate() {
                acc += x.1;
                if acc >= c.top_p {
                    keep = i + 1;
                    break;
                }
            }
            cand.truncate(keep);
        }
        let total: f32 = cand.iter().map(|x| x.1).sum();
        let mut r = self.uniform() * total;
        for x in &cand {
            r -= x.1;
            if r <= 0.0 {
                return x.0;
            }
        }
        cand.last().map_or(0, |x| x.0)
    }
}

pub fn argmax(x: &[f32]) -> u32 {
    let mut best = 0;
    for (i, v) in x.iter().enumerate() {
        if *v > x[best] {
            best = i;
        }
    }
    best as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greedy_and_filters() {
        let logits = [0.0, 5.0, 1.0, 4.9];
        let mut s = Sampler::new(SamplerCfg::greedy());
        assert_eq!(s.sample(&logits, &[]), 1);
        // A strong repetition penalty flips the choice to the runner-up.
        let mut s = Sampler::new(SamplerCfg {
            repeat_penalty: 2.0,
            ..SamplerCfg::greedy()
        });
        assert_eq!(s.sample(&logits, &[1]), 3);
        // top_k = 1 is greedy at any temperature.
        let mut s = Sampler::new(SamplerCfg {
            top_k: 1,
            temperature: 5.0,
            seed: 7,
            ..SamplerCfg::default()
        });
        for _ in 0..50 {
            assert_eq!(s.sample(&logits, &[]), 1);
        }
        // With sampling, only the top-p mass is ever drawn.
        let mut s = Sampler::new(SamplerCfg {
            temperature: 1.0,
            top_k: 0,
            top_p: 0.9,
            repeat_penalty: 1.0,
            seed: 11,
            ..SamplerCfg::default()
        });
        for _ in 0..200 {
            let t = s.sample(&logits, &[]);
            assert!(t == 1 || t == 3, "{t}");
        }
    }
}
