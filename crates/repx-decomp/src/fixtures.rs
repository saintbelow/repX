//! Ghidra's datatests and the reference output made from them
//! (`tools/decomp_fixtures.py`), for tests and the progress report.

use crate::arch::SpecDir;
use crate::datatest::{build_arch, sections, DataTest};
use crate::translate::LangDump;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Everything the datatest checks read.
pub struct Fixtures {
    pub root: PathBuf,
    pub tests: Vec<(DataTest, String)>,
    pub pcode: BTreeMap<String, String>,
    pub firstpass: BTreeMap<String, String>,
    /// Ghidra's raw p-code part of the way through "decompile", keyed by
    /// "<action>@<n> <test>" (tools/ghidra_oracle/decomp_stage.cc).
    pub stages: BTreeMap<String, String>,
    pub langs: BTreeMap<String, LangDump>,
    pub outputs: BTreeMap<String, String>,
    pub skipped: Vec<String>,
}

impl Fixtures {
    /// Load from the repository (the crate's directory's grandparent).
    pub fn load() -> Result<Fixtures, String> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = root.join("third_party/ghidra/decompiler/datatests");
        let refdir = root.join("crates/repx-decomp/tests/ghidra");
        let xz = std::fs::read(refdir.join("ref.xz")).map_err(|e| e.to_string())?;
        let text = repx_core::compress::xz::decompress(&xz, 64 << 20).map_err(|e| e.to_string())?;
        let text = String::from_utf8(text).map_err(|e| e.to_string())?;
        let mut pcode = BTreeMap::new();
        let mut firstpass = BTreeMap::new();
        let mut stages = BTreeMap::new();
        let mut langs = BTreeMap::new();
        for (kind, name, body) in sections(&text) {
            match kind.as_str() {
                "pcode" => {
                    pcode.insert(name, body);
                }
                "firstpass" => {
                    firstpass.insert(name, body);
                }
                "stage" => {
                    stages.insert(name, body);
                }
                "lang" => {
                    langs.insert(name, LangDump::parse(&body)?);
                }
                _ => {}
            }
        }
        let skipped: Vec<String> = std::fs::read_to_string(refdir.join("skipped.txt"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.to_string())
            .collect();
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("xml"))
            .collect();
        names.sort();
        let mut tests = Vec::new();
        let mut outputs = BTreeMap::new();
        for p in names {
            let name = p.file_stem().unwrap().to_string_lossy().to_string();
            let xml = std::fs::read_to_string(&p).map_err(|e| e.to_string())?;
            let t = DataTest::parse(&name, &xml)?;
            if let Ok(o) = std::fs::read_to_string(refdir.join(format!("{name}.out"))) {
                outputs.insert(name.clone(), o);
            }
            tests.push((t, xml));
        }
        Ok(Fixtures {
            root,
            tests,
            pcode,
            firstpass,
            stages,
            langs,
            outputs,
            skipped,
        })
    }

    pub fn spec_dir(&self) -> SpecDir {
        SpecDir(self.root.join("third_party/ghidra/decompiler/languages"))
    }

    /// The program a test describes, with Ghidra's p-code.
    pub fn arch(&self, t: &DataTest) -> Result<crate::arch::Architecture, String> {
        let lang = self.langs.get(&t.arch).ok_or("no language dump")?;
        let pcode = self.pcode.get(&t.name).ok_or("no p-code dump")?;
        build_arch(t, &self.spec_dir(), lang, pcode)
    }
}
