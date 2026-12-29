//! Demanglers against LLVM's: every symbol of a corpus of real names
//! (tools/make_demangle_corpus.py), read as llvm-cxxfilt or llvm-undname reads it.

use repx_core::demangle::demangle;

/// Every line's reading; returns (agree, unread, wrong examples).
fn run(file: &str) -> (usize, usize, Vec<String>) {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/demangle/{file}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let (mut agree, mut unread, mut wrong) = (0, 0, Vec::new());
    for line in text.lines() {
        let (m, want) = line.split_once('\t').unwrap();
        match demangle(m) {
            Some(got) if got == want => agree += 1,
            Some(got) => {
                // Where they part, with a little on each side.
                let at = want
                    .bytes()
                    .zip(got.bytes())
                    .take_while(|(a, b)| a == b)
                    .count();
                let from = at.saturating_sub(60);
                let w = want
                    .get(from..)
                    .unwrap_or(want)
                    .chars()
                    .take(140)
                    .collect::<String>();
                let g = got
                    .get(from..)
                    .unwrap_or(&got)
                    .chars()
                    .take(140)
                    .collect::<String>();
                wrong.push(format!(
                    "{}\n  want …{w}\n  got  …{g}",
                    &m[..m.len().min(120)]
                ))
            }
            None => {
                unread += 1;
                if std::env::var_os("REPX_SHOW_UNREAD").is_some() {
                    eprintln!("unread {m}");
                }
            }
        }
    }
    (agree, unread, wrong)
}

#[test]
fn itanium_names_read_as_llvm_reads_them() {
    let (agree, unread, wrong) = run("itanium.txt");
    eprintln!(
        "itanium: {agree} agree, {unread} unread, {} wrong",
        wrong.len()
    );
    for w in wrong.iter().take(25) {
        eprintln!("{w}");
    }
    assert!(
        wrong.is_empty(),
        "{} names read differently from LLVM",
        wrong.len()
    );
    // A few names use C++20 requires-clauses, whose substitutions LLVM
    // numbers in ways not matched here: they're left unread, never misread.
    assert!(
        agree >= 5748 && unread <= 7,
        "{agree} read, {unread} not read"
    );
}

#[test]
fn microsoft_names_read_as_llvm_undname_reads_them() {
    let (agree, unread, wrong) = run("msvc.txt");
    eprintln!(
        "microsoft: {agree} agree, {unread} unread, {} wrong",
        wrong.len()
    );
    for w in wrong.iter().take(25) {
        eprintln!("{w}");
    }
    assert!(
        wrong.is_empty(),
        "{} names read differently from llvm-undname",
        wrong.len()
    );
    assert!(unread == 0, "{unread} names not read");
}

#[test]
fn rust_v0_names_read_as_llvm_reads_them() {
    let (agree, unread, wrong) = run("rust_v0.txt");
    eprintln!(
        "rust v0: {agree} agree, {unread} unread, {} wrong",
        wrong.len()
    );
    for w in wrong.iter().take(25) {
        eprintln!("{w}");
    }
    assert!(
        wrong.is_empty(),
        "{} names read differently from LLVM",
        wrong.len()
    );
    assert!(unread == 0, "{unread} names not read");
}

#[test]
fn rust_legacy_names_decode_their_escapes() {
    // As rustc-demangle reads them: escapes decoded, the hash kept by
    // demangle() and dropped by the short form.
    for (m, want) in [
        ("_ZN4core3fmt5write17h0123456789abcdefE", "core::fmt::write::h0123456789abcdef"),
        ("_ZN71_$LT$Test$u20$$u2b$$u20$$u27$static$u20$as$u20$foo..Bar$LT$Test$GT$$GT$3bar17h0123456789abcdefE", "<Test + 'static as foo::Bar<Test>>::bar::h0123456789abcdef"),
        ("_ZN5alloc3vec12Vec$LT$T$GT$4push17h00000000000000ffE", "alloc::vec::Vec<T>::push::h00000000000000ff"),
        ("_ZN4test4main28_$u7b$$u7b$closure$u7d$$u7d$17h1111111111111111E", "test::main::{{closure}}::h1111111111111111"),
    ] {
        assert_eq!(demangle(m).as_deref(), Some(want), "{m}");
    }
    assert_eq!(
        repx_core::demangle::short("_ZN4core3fmt5write17h0123456789abcdefE").as_deref(),
        Some("core::fmt::write")
    );
    // Without a hash it is plain C++.
    assert_eq!(
        demangle("_ZN4core3fmt5writeE").as_deref(),
        Some("core::fmt::write")
    );
}

/// Every prefix of real names, and each with bytes changed: never a panic,
/// never a hang, never more than a bounded amount of text.
#[test]
fn hostile_names_never_panic() {
    let mut names = Vec::new();
    for f in ["itanium.txt", "msvc.txt", "rust_v0.txt"] {
        let text = std::fs::read_to_string(format!(
            "{}/tests/fixtures/demangle/{f}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        names.extend(
            text.lines()
                .step_by(7)
                .map(|l| l.split('\t').next().unwrap().to_string()),
        );
    }
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let alphabet = b"_ZNSIERTKPOJ0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ?@$";
    for n in &names {
        let b = n.as_bytes();
        for cut in (0..b.len()).step_by(3) {
            let _ = demangle(std::str::from_utf8(&b[..cut]).unwrap_or(""));
        }
        for _ in 0..6 {
            let mut m = b.to_vec();
            let at = (next() as usize) % m.len().max(1);
            if !m.is_empty() {
                m[at] = alphabet[(next() as usize) % alphabet.len()];
            }
            if let Ok(s) = std::str::from_utf8(&m) {
                if let Some(out) = demangle(s) {
                    assert!(out.len() <= 1 << 17, "{s} printed {} bytes", out.len());
                }
            }
        }
    }
    // Back-references that double the text each time stop instead.
    let mut deep = String::from("_Z1fI");
    for _ in 0..60 {
        deep.push_str("NS_1AIS_S_EE");
    }
    deep.push_str("EvT_");
    assert!(demangle(&deep).map_or(true, |o| o.len() <= 1 << 17));
    let nested = format!("_Z{}1fv{}", "N1a".repeat(5000), "E".repeat(5000));
    let _ = demangle(&nested);
    let rust = format!("_RNv{}C1a1f", "Nv".repeat(5000));
    let _ = demangle(&rust);
    let ms = format!("?f@{}@YAXXZ", "?$A@".repeat(3000));
    let _ = demangle(&ms);
}

#[test]
fn short_names_drop_what_is_around_the_name() {
    use repx_core::demangle::short;
    for (m, want) in [
        (
            "_ZNSt3__16vectorIiNS_9allocatorIiEEE9push_backEOi",
            "std::__1::vector<int, std::__1::allocator<int>>::push_back",
        ),
        ("_ZN5outer5innerIcE1gIiEEvT_", "outer::inner<char>::g<int>"),
        ("_ZZ1fvENKUlvE_clEv", "f()::'lambda'()::operator()"),
        ("_ZN1AcviEv", "A::operator int"),
        ("_Znam", "operator new[]"),
        ("_ZTV1A", "vtable for A"),
        ("_ZThn8_N1B1fEv", "non-virtual thunk to B::f"),
        (
            "_ZNKSt3__14pairIibE5firstEv",
            "std::__1::pair<int, bool>::first",
        ),
        ("?f@A@@QEAAXH@Z", "A::f"),
        ("??0Fancy@net@@QAE@XZ", "net::Fancy::Fancy"),
        ("??_R0?AVA@@@8", "class A `RTTI Type Descriptor'"),
        ("??_7Fancy@net@@6B@", "net::Fancy::`vftable'"),
        ("?made@Base@net@@1HA", "net::Base::made"),
        ("?getter@er@deep@@YAP8Shape@12@BEHXZXZ", "deep::er::getter"),
        ("??2Fancy@net@@SAPAXI@Z", "net::Fancy::operator new"),
        (
            "_RNvNtNtNtCs37W43jpYuZ6_3std3sys3pal4unix14abort_internal",
            "std::sys::pal::unix::abort_internal",
        ),
    ] {
        assert_eq!(short(m).as_deref(), Some(want), "{m}");
    }
}
