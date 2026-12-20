//! The reasoning engine against code whose behaviour is known
//! (repx-core/tests/fixtures/mind.c), built for two architectures.

use repx_assist::mind::{diff, Mind, Topic};
use repx_assist::Session;
use repx_core::analysis::Analysis;
use repx_core::image::Image;

const X64: &[u8] = include_bytes!("../../repx-core/tests/fixtures/mind_x64.o");
const A64: &[u8] = include_bytes!("../../repx-core/tests/fixtures/mind_a64.o");

fn analysis(b: &[u8]) -> Analysis {
    Analysis::run(Image::load(b).expect("fixture"))
}

#[test]
fn known_behaviour_is_recognized_on_both_architectures() {
    for b in [X64, A64] {
        let a = analysis(b);
        let m = Mind::new(&a);
        let arch = a.image.arch();
        for (name, id, claim) in [
            ("hash_name", "constant", "FNV"),
            ("checksum", "constant", "CRC-32"),
            ("unmask_bytes", "xor-loop", "XOR"),
            ("call_home", "network-client", "TCP"),
            ("serve", "network-server", "incoming"),
            ("run_it", "run-program", "id > /dev/null"),
            ("make_code", "executable-memory", "executable"),
            ("watch_for_debugger", "anti-debug", "debugged"),
            ("show_help", "print-usage", "help"),
            ("read_options", "parse-options", "options"),
            ("die", "fatal-error", "ends the program"),
            ("new_buffer", "wrapper", "malloc"),
            ("tree_sum", "recursive", "recursively"),
        ] {
            let f = a.find(name).unwrap_or_else(|| panic!("{arch}: no {name}"));
            let beliefs = m.beliefs(f.addr);
            let hit = beliefs.iter().find(|b| b.id == id);
            let hit = hit.unwrap_or_else(|| panic!("{arch} {name}: wanted {id}, got {beliefs:#?}"));
            assert!(hit.claim.contains(claim), "{arch} {name}: {}", hit.claim);
            assert!(
                hit.confidence < 1.0 && !hit.evidence.is_empty(),
                "{arch} {name}"
            );
            // Evidence must point into the function it is about.
            assert!(
                hit.evidence.iter().all(|e| f.contains(e.addr)),
                "{arch} {name}: {hit:#?}"
            );
        }
    }
}

#[test]
fn look_alikes_stay_quiet() {
    for b in [X64, A64] {
        let a = analysis(b);
        let m = Mind::new(&a);
        for name in [
            "sort_ints",
            "matmul",
            "text_length",
            "copy_bytes",
            "make_data",
        ] {
            let f = a.find(name).unwrap();
            let loud: Vec<_> = m
                .beliefs(f.addr)
                .into_iter()
                .filter(|b| b.topic != Topic::Structure)
                .collect();
            assert!(loud.is_empty(), "{} {name}: {loud:#?}", a.image.arch());
        }
    }
}

#[test]
fn questions_are_answered_from_the_code() {
    let a = analysis(X64);
    let m = Mind::new(&a);
    let mut s = Session::new(&m);
    let mut check = |q: &str, read_as: &str, want: &[&str]| {
        let r = s.ask(q);
        assert_eq!(r.read_as, read_as, "{q}");
        let text = r.lines.join("\n");
        for w in want {
            assert!(text.contains(w), "{q}: wanted {w:?} in\n{text}");
        }
        text
    };
    check("Who calls malloc?", "what uses malloc?", &["new_buffer"]);
    check(
        "what does start call?",
        "what does start call?",
        &["call_home", "run_it", "die"],
    );
    check(
        "how does start reach connect?",
        "how does start reach connect?",
        &["start", "call_home", "→ connect"],
    );
    check(
        "does this program use the network?",
        "does it do anything with network, and where?",
        &["call_home", "serve", "socket(2, 1, 0)"],
    );
    check(
        "Is there any encryption?",
        "does it do anything with crypto, and where?",
        &["checksum", "unmask_bytes"],
    );
    check(
        "does it detect debuggers?",
        "does it do anything with anti-debugging, and where?",
        &["watch_for_debugger"],
    );
    check(
        "where is \"fatal\" used?",
        "where is the text \"fatal\" used?",
        &["die"],
    );
    check(
        "which functions are recursive?",
        "which functions are recursive?",
        &["tree_sum"],
    );
    check(
        "how many functions are there?",
        "how many functions?",
        &["19 functions"],
    );
    check(
        "what does this program do?",
        "what is this program?",
        &["ELF", "Start at"],
    );
    // "it" follows the conversation.
    check(
        "what does unmask_bytes do?",
        "what does unmask_bytes do?",
        &["XOR"],
    );
    check(
        "who calls it?",
        "what uses unmask_bytes?",
        &["Nothing refers to it directly"],
    );
    // A name that is also an English word isn't taken for a function.
    let r = s.ask("write me a poem about the sea");
    assert!(!r.understood, "{r:?}");
    assert!(r.lines[0].contains("don't recognize"));
}

#[test]
fn an_unseen_capability_is_reported_as_unseen() {
    let a = analysis(include_bytes!("../../repx-core/tests/fixtures/hello_x64.o"));
    let m = Mind::new(&a);
    let r = Session::new(&m).ask("does it use the network?");
    assert!(r.lines[0].contains("no sign of network"), "{r:?}");
}

#[test]
fn diff_finds_only_what_changed() {
    let a = analysis(X64);
    let old = Mind::new(&a);
    assert!(diff(&old, &old)
        .iter()
        .all(|m| m.similarity == 1.0 && m.old == m.new));

    // Change one instruction byte in `make_data` (PROT 3 -> 1).
    let f = a.find("make_data").unwrap();
    let at = a.image.file_offset(f.addr).unwrap();
    let mut patched = X64.to_vec();
    let body = &mut patched[at..at + f.size() as usize];
    let k = body
        .windows(5)
        .position(|w| w == [0xba, 3, 0, 0, 0])
        .expect("mov edx, 3");
    body[k + 1] = 1;
    let b = analysis(&patched);
    let changed: Vec<_> = diff(&old, &Mind::new(&b))
        .into_iter()
        .filter(|m| m.similarity < 1.0)
        .collect();
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(changed[0].old, Some(f.addr));
    assert!(changed[0].similarity > 0.9);
}

#[test]
fn ordinary_constants_are_not_references() {
    // make_code passes 4096 to mprotect; that is a size, not a pointer.
    let a = analysis(X64);
    let code = a.find("make_code").unwrap();
    assert!(
        code.refs
            .iter()
            .all(|r| a.image.imports.contains_key(&r.to)),
        "{:?}",
        code.refs
    );
}
