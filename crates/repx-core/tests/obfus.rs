//! Stack strings and API hashing, against tests/fixtures/obfus.c: each
//! stack_* function builds the string its comment names, and each hash
//! constant's comment says its algorithm and function, as an independent
//! Python implementation computed them.

use repx_core::analysis::Analysis;
use repx_core::image::Image;

fn file(f: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn source() -> String {
    String::from_utf8(file("obfus.c")).unwrap()
}
const FILES: [&str; 4] = ["obfus_x64.o", "obfus_x86.o", "obfus_a64.o", "obfus_x64.dll"];

#[test]
fn stack_strings_are_read_back_on_every_cpu() {
    // "// stack string: TEXT" then the function it is in.
    let src = source();
    let lines: Vec<&str> = src.lines().collect();
    let want: Vec<(String, String, bool)> = lines
        .iter()
        .enumerate()
        .filter_map(|(k, l)| {
            let t = l.strip_prefix("// stack string: ")?;
            let (t, wide) = t
                .strip_suffix(" (UTF-16)")
                .map_or((t, false), |t| (t, true));
            let name = lines[k + 1].split('(').next()?.rsplit(' ').next()?;
            Some((name.to_string(), t.to_string(), wide))
        })
        .collect();
    assert_eq!(want.len(), 4);
    for f in FILES {
        let a = Analysis::run(Image::load(&file(f)).unwrap());
        let found = repx_core::obfus::stack_strings(&a);
        for (name, text, wide) in &want {
            let at = a
                .functions
                .values()
                .find(|x| &x.name == name)
                .unwrap_or_else(|| panic!("{f}: {name}"))
                .addr;
            assert!(
                found
                    .iter()
                    .any(|s| s.function == at && &s.text == text && s.wide == *wide),
                "{f}: {name} builds {text:?}: {found:?}"
            );
        }
        // Nothing else, and none of it is in the file's data.
        assert_eq!(found.len(), want.len(), "{f}: {found:?}");
        let plain: Vec<String> = repx_core::strings::extract(&file(f), 4)
            .into_iter()
            .map(|s| s.text)
            .collect();
        assert!(
            found
                .iter()
                .all(|s| !plain.iter().any(|p| p.contains(&s.text))),
            "{f}"
        );
    }
}

#[test]
fn api_hashes_name_the_functions_they_stand_for() {
    let want: Vec<(u32, String, String)> = source()
        .lines()
        .filter_map(|l| {
            let (code, note) = l.split_once("; // ")?;
            let hex = code
                .split("0x")
                .nth(1)?
                .trim_end_matches(')')
                .trim_end_matches(';');
            let (algo, api) = note.split_once(' ')?;
            Some((
                u32::from_str_radix(hex, 16).ok()?,
                algo.to_string(),
                api.to_string(),
            ))
        })
        .collect();
    assert_eq!(want.len(), 8);
    let name = |algo: &str| match algo {
        "ror13z" => "ror13, with NUL",
        "fnv1a" => "FNV-1a",
        "crc32" => "CRC-32",
        x => {
            if x == "ror13" {
                "ror13"
            } else if x == "djb2" {
                "djb2"
            } else {
                "sdbm"
            }
        }
    };
    for f in FILES {
        let a = Analysis::run(Image::load(&file(f)).unwrap());
        let found = repx_core::obfus::api_hashes(&a);
        for (v, algo, api) in &want {
            assert!(
                found
                    .iter()
                    .any(|h| h.value == *v && h.algorithm == name(algo) && h.api == api),
                "{f}: 0x{v:x} {algo} {api}: {found:?}"
            );
        }
        assert_eq!(
            found
                .iter()
                .map(|h| h.value)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            want.len(),
            "{f}: {found:?}"
        );
    }
}

#[test]
fn ordinary_programs_hide_nothing() {
    for f in [
        "hello_x64.o",
        "libflow_x64.so",
        "libflow_a64.so",
        "libzoo_x86_64.so",
        "sigprog_x64.so",
        "mind_x64.o",
        "flow_x86.o",
        "debug_x64.dll",
    ] {
        let a = Analysis::run(Image::load(&file(f)).unwrap());
        assert!(
            repx_core::obfus::api_hashes(&a).is_empty(),
            "{f}: {:?}",
            repx_core::obfus::api_hashes(&a)
        );
        assert!(
            repx_core::obfus::stack_strings(&a).is_empty(),
            "{f}: {:?}",
            repx_core::obfus::stack_strings(&a)
        );
    }
}

#[test]
fn xor_search_finds_text_hidden_by_a_one_byte_key() {
    // "// xor-hidden 0x5a: TEXT", "// add-hidden 0x11: TEXT", "// rol-hidden 3: TEXT"
    let src = source();
    let want: Vec<(String, String)> = src
        .lines()
        .filter_map(|l| {
            let (how, text) = l.strip_prefix("// ")?.split_once(": ")?;
            let (op, key) = how.split_once("-hidden ")?;
            let name = match op {
                "xor" => format!("XOR {key}"),
                "add" => format!("ADD {key}"),
                "rol" => format!("ROL {key}"),
                _ => return None,
            };
            Some((name, text.to_string()))
        })
        .collect();
    assert_eq!(want.len(), 3);
    for f in FILES {
        let data = file(f);
        for (enc, text) in &want {
            let needle = &text.as_bytes()[..6];
            let hits = repx_core::obfus::xor_search(&data, needle, 50);
            // Where hidden text ends can't be known: other bytes may decode too.
            assert!(
                hits.iter()
                    .any(|h| &h.encoding.name() == enc && h.text.contains(text.as_str())),
                "{f}: {enc} {text}: {hits:?}"
            );
        }
        // Text in plain sight isn't reported, nor anything in a C program.
        assert!(
            repx_core::obfus::xor_search(&data, b"stack_url", 50).is_empty() || f.ends_with(".o"),
            "{f}"
        );
    }
    assert!(repx_core::obfus::xor_search(&file("hello_x64.o"), b"http", 50).is_empty());
}
