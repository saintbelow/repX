// Ported from Ghidra 12.0.3's testfunction.cc and test.cc (Apache-2.0); see
// third_party/ghidra/NOTICE.
//! Ghidra's decompiler regression tests ("datatests"), run the way Ghidra's
//! own runner runs them: build the program from the test's
//! `<binaryimage>`, run its console script, and match each
//! `<stringmatch>` pattern line by line against what the script printed,
//! counting how many times it matched.

use crate::arch::{load_language, Architecture, SpecDir};
use crate::console::Console;
use crate::translate::{DumpTranslate, LangDump};
use repx_core::regex::Regex;
use repx_core::xml::Element;
use std::rc::Rc;

/// One `<stringmatch>` (`FunctionTestProperty`).
#[derive(Clone, Debug)]
pub struct Property {
    pub name: String,
    pub min: i32,
    pub max: i32,
    pub patterns: Vec<String>,
}

impl Property {
    /// As `FunctionTestProperty::restoreXml`: each line of the pattern
    /// (leading blanks dropped) must match consecutive output lines.
    fn from_xml(el: &Element) -> Property {
        let mut patterns = Vec::new();
        // Ghidra's XML reader is byte-oriented: `&#xc2;&#xa3;` is two
        // bytes, the UTF-8 of one character. Read character references
        // below 0x100 the same way.
        let mut line = el.text();
        if line.chars().all(|c| (c as u32) < 0x100) && line.chars().any(|c| (c as u32) >= 0x80) {
            let bytes: Vec<u8> = line.chars().map(|c| c as u32 as u8).collect();
            line = String::from_utf8_lossy(&bytes).into_owned();
        }
        let mut rest = line.as_str();
        loop {
            rest = rest.trim_start_matches([' ', '\t']);
            if rest.is_empty() {
                break;
            }
            match rest.find('\n') {
                Some(k) => {
                    patterns.push(rest[..k].to_string());
                    rest = &rest[k + 1..];
                }
                None => {
                    patterns.push(rest.to_string());
                    break;
                }
            }
        }
        let num = |k: &str| el.attr(k).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        Property {
            name: el.attr("name").unwrap_or("").to_string(),
            min: num("min"),
            max: num("max"),
            patterns,
        }
    }

    /// As `startTest`/`processLine`/`endTest` over the whole output.
    pub fn check(&self, output: &str) -> Result<bool, String> {
        let res: Result<Vec<Regex>, String> =
            self.patterns.iter().map(|p| Regex::new(p, false)).collect();
        let res = res?;
        let mut count = 0;
        let mut patnum = 0usize;
        let mut lines: Vec<&str> = output.split('\n').collect();
        if output.ends_with('\n') {
            lines.pop();
        }
        for line in lines {
            if res.is_empty() {
                break;
            }
            if res[patnum].is_match(line) {
                patnum += 1;
                if patnum >= res.len() {
                    count += 1;
                    patnum = 0;
                }
            } else if patnum > 0 {
                patnum = 0;
                if res[patnum].is_match(line) {
                    patnum += 1;
                }
            }
        }
        Ok(count >= self.min && count <= self.max)
    }
}

/// A parsed datatest.
#[derive(Clone, Debug)]
pub struct DataTest {
    pub name: String,
    pub arch: String,
    pub image: Element,
    pub commands: Vec<String>,
    pub properties: Vec<Property>,
}

impl DataTest {
    pub fn parse(name: &str, text: &str) -> Result<DataTest, String> {
        let root = repx_core::xml::parse(text)?;
        if root.name != "decompilertest" {
            return Err(format!(
                "Test file {name} has unrecognized XML tag: {}",
                root.name
            ));
        }
        let mut image = None;
        let mut commands = Vec::new();
        let mut properties = Vec::new();
        for el in root.elements() {
            match el.name.as_str() {
                "binaryimage" => image = Some(el.clone()),
                "script" => {
                    for c in el.elements() {
                        commands.push(c.text().replace('\r', "").replace('\n', " "));
                    }
                }
                "stringmatch" => properties.push(Property::from_xml(el)),
                other => return Err(format!("Unknown tag in <decompilertest>: {other}")),
            }
        }
        let image = image.ok_or("No <binaryimage> tag in <decompilertest>")?;
        let arch = image.attr("arch").unwrap_or("").to_string();
        Ok(DataTest {
            name: name.to_string(),
            arch,
            image,
            commands,
            properties,
        })
    }
}

/// What running one test gave.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// Checks applied and passed; when the script failed, none apply (as
    /// in Ghidra's runner).
    pub applied: usize,
    pub passed: usize,
    pub failed_names: Vec<String>,
    /// The bulk output, which the checks see.
    pub output: String,
    /// The console's messages.
    pub console: String,
    pub error: Option<String>,
}

/// Build the program a test describes, with p-code from Ghidra's dumps.
pub fn build_arch(
    test: &DataTest,
    files: &SpecDir,
    lang: &LangDump,
    pcode: &str,
) -> Result<Architecture, String> {
    let spec = load_language(&test.arch, Some(files))?;
    let translate = DumpTranslate::new(lang, pcode)?;
    Architecture::new(Box::new(translate), &spec, Some(&test.image))
}

/// Run a test (`FunctionTestCollection::runTests`). `group` picks the
/// root action, as `decomp_ref raw` does; `raw` replaces each `print C`
/// with `print raw`.
pub fn run_test(test: &DataTest, arch: Architecture, group: &str, raw: bool) -> Outcome {
    run_test_until(test, arch, group, raw, None)
}

/// As [`run_test`], with the root action cut off after its member
/// `stop_after` (compare `tools/ghidra_oracle/decomp_stage.cc`).
pub fn run_test_until(
    test: &DataTest,
    arch: Architecture,
    group: &str,
    raw: bool,
    stop_after: Option<&str>,
) -> Outcome {
    let mut out = Outcome::default();
    let mut con = Console::new(Rc::new(arch));
    con.current = group.to_string();
    con.stop_after = stop_after.map(str::to_string);
    let commands: Vec<String> = test
        .commands
        .iter()
        .map(|c| {
            if raw && c.contains("print C") {
                "print raw".to_string()
            } else {
                c.clone()
            }
        })
        .collect();
    con.run(&commands);
    out.output = con.bulk.clone();
    out.console = con.out.clone();
    if con.in_error {
        out.error = Some(format!("Execution failed for {}", test.name));
        return out;
    }
    if out.output.is_empty() {
        out.error = Some(format!("No output for {}", test.name));
        return out;
    }
    for p in &test.properties {
        out.applied += 1;
        match p.check(&out.output) {
            Ok(true) => out.passed += 1,
            _ => out.failed_names.push(p.name.clone()),
        }
    }
    out
}

/// Sections of the packed reference file (`tools/decomp_fixtures.py`):
/// "== pcode <test>" and "== lang <arch>".
pub fn sections(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, String, String)> = None;
    for line in text.split_inclusive('\n') {
        if let Some(h) = line.strip_prefix("== ") {
            if let Some(c) = cur.take() {
                out.push(c);
            }
            let h = h.trim_end();
            let (kind, name) = h.split_once(' ').unwrap_or((h, ""));
            cur = Some((kind.to_string(), name.to_string(), String::new()));
        } else if let Some(c) = cur.as_mut() {
            c.2.push_str(line);
        }
    }
    if let Some(c) = cur {
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_line_patterns_match_consecutive_lines() {
        let el = repx_core::xml::parse(
            "<stringmatch name=\"a\" min=\"1\" max=\"1\">case 1:\n  case 10:\n  return 2;</stringmatch>",
        )
        .unwrap();
        let p = Property::from_xml(&el);
        assert_eq!(p.patterns, vec!["case 1:", "case 10:", "return 2;"]);
        assert!(p.check("x\n  case 1:\n  case 10:\n  return 2;\n").unwrap());
        assert!(!p.check("case 1:\nfoo\ncase 10:\nreturn 2;\n").unwrap());
        let el = repx_core::xml::parse(
            "<stringmatch name=\"b\" min=\"0\" max=\"0\">SBORROW</stringmatch>",
        )
        .unwrap();
        assert!(Property::from_xml(&el).check("return x;\n").unwrap());
    }

    #[test]
    fn hostile_tests_are_errors_not_panics() {
        let t = "<decompilertest><binaryimage arch=\"x86:LE:64:default:gcc\"><bytechunk space=\"ram\" offset=\"0x10\">c3</bytechunk></binaryimage><script><com>lo fu f</com></script><stringmatch name=\"n\" min=\"1\" max=\"1\">x</stringmatch></decompilertest>";
        assert!(DataTest::parse("t", t).is_ok());
        for cut in 0..t.len() {
            let _ = DataTest::parse("t", &t[..cut]);
        }
        let mut seed = 7u32;
        for _ in 0..2000 {
            let mut b = t.as_bytes().to_vec();
            for _ in 0..3 {
                seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
                let k = (seed >> 8) as usize % b.len();
                b[k] = (seed >> 16) as u8 & 0x7f;
            }
            let _ = DataTest::parse("t", &String::from_utf8_lossy(&b));
        }
    }
}
