//! Where models live, and the tier ladder.
//!
//! remX runs any GGUF it can parse. It looks in `~/.repx/models` (or
//! `$REPX_MODELS`, `:`-separated) and in Ollama's store
//! (`~/.ollama/models`, or `$OLLAMA_MODELS`), whose manifests map names like
//! `qwen3-coder:30b` to content-addressed blobs that are plain GGUF files.
//! Nothing is downloaded or uploaded.
//!
//! Tiers grow roughly ×4–×10 in parameters per step — the "exponential"
//! ladder. A bigger GGUF is a drop-in: same engine, same commands.

use crate::gguf::Gguf;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Tier {
    /// < 1B parameters: runs in a browser tab.
    Nano,
    /// 1–4B: laptops, fast.
    Small,
    /// 4–15B: workstation.
    Base,
    /// 15B+ (or MoE with 15B+ total): the smart tier.
    Large,
}

impl Tier {
    pub fn of(params: u64) -> Tier {
        match params {
            p if p < 1_000_000_000 => Tier::Nano,
            p if p < 4_000_000_000 => Tier::Small,
            p if p < 15_000_000_000 => Tier::Base,
            _ => Tier::Large,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Tier::Nano => "nano",
            Tier::Small => "small",
            Tier::Base => "base",
            Tier::Large => "large",
        }
    }

    pub fn parse(s: &str) -> Option<Tier> {
        Some(match s {
            "nano" => Tier::Nano,
            "small" => Tier::Small,
            "base" => Tier::Base,
            "large" => Tier::Large,
            _ => return None,
        })
    }
}

/// A model file found on disk.
#[derive(Clone, Debug)]
pub struct Entry {
    /// `qwen3-coder:30b` (Ollama) or the file name.
    pub name: String,
    pub path: PathBuf,
    pub size: u64,
    /// "ollama" or "repx".
    pub source: &'static str,
}

/// Header facts, read without loading the model.
#[derive(Clone, Debug)]
pub struct Info {
    pub arch: String,
    pub title: String,
    pub params: u64,
    pub quant: String,
    pub ctx: u64,
    pub experts: u64,
    pub tier: Tier,
    /// `None` if remX can run it; otherwise why not.
    pub unsupported: Option<String>,
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

pub fn repx_dirs() -> Vec<PathBuf> {
    if let Some(v) = std::env::var_os("REPX_MODELS") {
        return std::env::split_paths(&v).collect();
    }
    home()
        .map(|h| vec![h.join(".repx").join("models")])
        .unwrap_or_default()
}

fn ollama_dir() -> Option<PathBuf> {
    std::env::var_os("OLLAMA_MODELS")
        .map(PathBuf::from)
        .or_else(|| home().map(|h| h.join(".ollama").join("models")))
}

/// Every model file remX can see, largest first.
pub fn scan() -> Vec<Entry> {
    let mut out = Vec::new();
    for dir in repx_dirs() {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "gguf") {
                    let size = e.metadata().map_or(0, |m| m.len());
                    out.push(Entry {
                        name: p
                            .file_stem()
                            .map_or_else(String::new, |s| s.to_string_lossy().into_owned()),
                        path: p,
                        size,
                        source: "repx",
                    });
                }
            }
        }
    }
    if let Some(base) = ollama_dir() {
        scan_ollama(&base, &mut out);
    }
    // Largest first; at equal size, official/first-party builds (no
    // `namespace/` prefix) before third-party fine-tunes, so `auto` never
    // picks a community variant over the original by alphabetical accident.
    out.sort_by(|a, b| {
        b.size
            .cmp(&a.size)
            .then(a.name.contains('/').cmp(&b.name.contains('/')))
            .then(a.name.cmp(&b.name))
    });
    out
}

fn scan_ollama(base: &Path, out: &mut Vec<Entry>) {
    // manifests/<registry>/<namespace>/<model>/<tag>
    let man = base.join("manifests");
    let walk = |p: &Path| {
        std::fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
    };
    for reg in walk(&man) {
        for ns in walk(&reg) {
            for model in walk(&ns) {
                for tag in walk(&model) {
                    let Ok(text) = std::fs::read_to_string(&tag) else {
                        continue;
                    };
                    let Some(digest) = model_digest(&text) else {
                        continue;
                    };
                    let blob = base.join("blobs").join(digest.replace(':', "-"));
                    let Ok(meta) = std::fs::metadata(&blob) else {
                        continue;
                    };
                    let nsname = ns
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let m = model
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let t = tag
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let name = if nsname == "library" {
                        format!("{m}:{t}")
                    } else {
                        format!("{nsname}/{m}:{t}")
                    };
                    out.push(Entry {
                        name,
                        path: blob,
                        size: meta.len(),
                        source: "ollama",
                    });
                }
            }
        }
    }
}

/// The digest of the `application/vnd.ollama.image.model` layer.
fn model_digest(manifest: &str) -> Option<String> {
    let at = manifest.find("application/vnd.ollama.image.model")?;
    // The layer object holding the media type also holds its digest; look
    // within the enclosing {...}.
    let start = manifest[..at].rfind('{')?;
    let end = at + manifest[at..].find('}')?;
    let obj = &manifest[start..end];
    let d = obj.find("\"digest\"")?;
    let rest = &obj[d + 8..];
    let q1 = rest.find('"')?;
    let rest = &rest[q1 + 1..];
    let q2 = rest.find('"')?;
    let digest = &rest[..q2];
    (digest.starts_with("sha256:")
        && digest.len() == 71
        && digest[7..].bytes().all(|b| b.is_ascii_hexdigit()))
    .then(|| digest.to_string())
}

pub fn info(path: &Path) -> Result<Info, crate::gguf::Error> {
    let g = Gguf::open(path)?;
    let arch = g.get_str("general.architecture").unwrap_or("?").to_string();
    let params = g
        .get_u64("general.parameter_count")
        .unwrap_or_else(|| g.tensors.iter().map(|t| t.elements()).sum());
    let k = |s: &str| format!("{arch}.{s}");
    let unsupported = match arch.as_str() {
        "llama" | "qwen2" | "qwen3" | "qwen3moe" => None,
        _ => Some(format!("architecture {arch}")),
    }
    .or_else(|| {
        (g.get_str("tokenizer.ggml.model") != Some("gpt2")).then(|| {
            format!(
                "tokenizer {}",
                g.get_str("tokenizer.ggml.model").unwrap_or("?")
            )
        })
    });
    Ok(Info {
        title: g.get_str("general.name").unwrap_or("").to_string(),
        quant: g
            .get_u64("general.file_type")
            .and_then(crate::model::file_type_name)
            .unwrap_or("?")
            .to_string(),
        ctx: g.get_u64(&k("context_length")).unwrap_or(0),
        experts: g.get_u64(&k("expert_count")).unwrap_or(0),
        tier: Tier::of(params),
        params,
        arch,
        unsupported,
    })
}

/// Total physical memory, when the OS will say.
pub fn total_memory() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn sysctlbyname(
                name: *const std::ffi::c_char,
                old: *mut std::ffi::c_void,
                oldlen: *mut usize,
                new: *const std::ffi::c_void,
                newlen: usize,
            ) -> i32;
        }
        let mut v: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        // SAFETY: a valid NUL-terminated name and an out-buffer of the
        // documented size for hw.memsize (u64).
        let rc = unsafe {
            sysctlbyname(
                c"hw.memsize".as_ptr(),
                &mut v as *mut u64 as *mut _,
                &mut len,
                std::ptr::null(),
                0,
            )
        };
        return (rc == 0).then_some(v);
    }
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string("/proc/meminfo").ok()?;
        let kb: u64 = s
            .lines()
            .find(|l| l.starts_with("MemTotal:"))?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()?;
        return Some(kb * 1024);
    }
    #[allow(unreachable_code)]
    None
}

/// Resolve a model spec: a path, a catalog name (`qwen3-coder:30b`,
/// `qwen3-coder`, a file stem), a tier (`nano` … `large`), or `auto` — the
/// largest runnable model that fits in ~85% of RAM.
pub fn resolve(spec: &str) -> Result<Entry, String> {
    let p = Path::new(spec);
    if p.is_file() {
        return Ok(Entry {
            name: p
                .file_name()
                .map_or_else(String::new, |s| s.to_string_lossy().into_owned()),
            size: std::fs::metadata(p).map_or(0, |m| m.len()),
            path: p.to_path_buf(),
            source: "path",
        });
    }
    let all = scan();
    if all.is_empty() {
        return Err(format!(
            "no models found. Put a GGUF in {} (e.g. Qwen3-0.6B-Q8_0.gguf), or `ollama pull qwen3:0.6b`.",
            repx_dirs().first().map_or_else(|| "~/.repx/models".into(), |d| d.display().to_string())
        ));
    }
    let runnable = |e: &Entry| info(&e.path).is_ok_and(|i| i.unsupported.is_none());
    if let Some(e) = all.iter().find(|e| e.name == spec) {
        return Ok(e.clone());
    }
    if let Some(e) = all
        .iter()
        .find(|e| e.name.split(':').next() == Some(spec) || e.name.starts_with(&format!("{spec}:")))
    {
        return Ok(e.clone());
    }
    if spec == "auto" || spec.is_empty() {
        let budget = total_memory().map_or(u64::MAX, |m| m / 100 * 85);
        return all
            .iter()
            .filter(|e| e.size <= budget)
            .find(|e| runnable(e))
            .cloned()
            .ok_or_else(|| "no runnable model fits in memory".to_string());
    }
    if let Some(t) = Tier::parse(spec) {
        let mut hits: Vec<&Entry> = all
            .iter()
            .filter(|e| info(&e.path).is_ok_and(|i| i.tier == t && i.unsupported.is_none()))
            .collect();
        hits.sort_by_key(|e| std::cmp::Reverse(e.size));
        return hits
            .first()
            .map(|e| (*e).clone())
            .ok_or_else(|| format!("no runnable {spec}-tier model installed"));
    }
    Err(format!("no model {spec:?} (see `repx models`)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ollama_manifest_digest() {
        let m = r#"{"schemaVersion":2,"config":{"digest":"sha256:aaaa"},"layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:1194192cf2a187eb02722edcc3f77b11d21f537048ce04b67ccf8ba78863006a","size":1},{"mediaType":"application/vnd.ollama.image.license","digest":"sha256:bbbb"}]}"#;
        assert_eq!(
            model_digest(m).as_deref(),
            Some("sha256:1194192cf2a187eb02722edcc3f77b11d21f537048ce04b67ccf8ba78863006a")
        );
        assert_eq!(
            model_digest(
                r#"{"layers":[{"mediaType":"application/vnd.ollama.image.model","digest":"../../etc"}]}"#
            ),
            None
        );
    }

    #[test]
    fn tiers_step_up() {
        assert_eq!(Tier::of(596_049_920), Tier::Nano);
        assert_eq!(Tier::of(1_700_000_000), Tier::Small);
        assert_eq!(Tier::of(8_000_000_000), Tier::Base);
        assert_eq!(Tier::of(30_532_122_624), Tier::Large);
        assert!(Tier::Nano < Tier::Large);
    }
}
