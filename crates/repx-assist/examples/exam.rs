//! Examine repX's model on questions written by hand.
//!
//! ```sh
//! cargo run --release -p repx-assist --example exam -- MODEL odd|even|all [verbose]
//! ```
//!
//! Each line of `tools/slm/exam.txt` gives the first action a request should
//! lead to. Every request starts a new conversation about the same file. The
//! older keyword parser is scored on the same questions for comparison.

use repx_assist::ask::{Query, Rank};
use repx_assist::crew::Crew;
use repx_assist::desk::{Desk, Facts};
use repx_assist::mind::Topic;
use repx_assist::{Mind, Session};
use repx_core::{analysis::Analysis, image::Image};
use std::sync::Arc;

/// What the older parser would do, in the same words.
fn before(q: &Query) -> String {
    match q {
        Query::Overview => "overview".into(),
        Query::Start => "start".into(),
        Query::Names => "names".into(),
        Query::Describe(_) => "read".into(),
        Query::Callers(_) => "callers".into(),
        Query::Callees(_) => "callees".into(),
        Query::Path(..) => "path".into(),
        Query::Text(_) => "text".into(),
        Query::Similar(_) => "similar".into(),
        Query::At(_) => "at".into(),
        Query::Count(k) => format!("count {k}"),
        Query::Rank(r) => format!(
            "rank {}",
            match r {
                Rank::Largest => "largest",
                Rank::Complex => "complex",
                Rank::Called => "called",
                Rank::Uncalled => "uncalled",
                Rank::Recursive => "recursive",
                Rank::Dispatchers => "dispatchers",
            }
        ),
        Query::About(t) => format!(
            "find {}",
            match t {
                Topic::AntiDebug => "debug",
                Topic::Loading => "loading",
                Topic::Injection => "injection",
                t => t.label(),
            }
        ),
        Query::Unknown => "say".into(),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let slm = Arc::new(
        repx_slm::Slm::read(&std::fs::read(&args[0]).expect("model")).expect("a repX model"),
    );
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let bytes =
        std::fs::read(format!("{root}/crates/repx-core/tests/fixtures/mind_x64.o")).expect("file");
    let a = Analysis::run(Image::load(&bytes).expect("image"));
    let m = Mind::new(&a);
    let facts = Facts::learn(&bytes, &m);
    let d = Desk {
        mind: &m,
        facts: &facts,
    };
    let exam = std::fs::read_to_string(format!("{root}/tools/slm/exam.txt")).expect("exam");
    let (mut n, mut right, mut old, mut exact) = (0, 0, 0, 0);
    let t = std::time::Instant::now();
    for (i, line) in exam
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .enumerate()
    {
        let part = if i % 2 == 0 { "odd" } else { "even" };
        if args[1] != "all" && args[1] != part {
            continue;
        }
        let (want, q) = line.split_once(" | ").expect("line");
        let r = Crew::default().talk(&slm, Some(&d), q);
        let got = r
            .steps
            .first()
            .map_or("say".to_string(), |s| s.verb.clone());
        // The kind of thing counts for these; for the rest, which thing too.
        let detail = r
            .steps
            .first()
            .map_or(String::new(), |s| s.what.to_lowercase());
        let mut w = want.splitn(2, ' ');
        let (verb, rest) = (w.next().unwrap_or(""), w.next().unwrap_or(""));
        let mentions = |x: &str| {
            let x = match x {
                "debug" if verb == "find" => "debugger checks".to_string(),
                "injection" => "process injection".into(),
                // The entry point is named for the address asked about.
                x if x.starts_with("0x") => a
                    .function_at(u64::from_str_radix(&x[2..], 16).unwrap_or(0))
                    .map_or(x.into(), |f| f.name.clone()),
                x => x.to_lowercase(),
            };
            detail.contains(&x) || matches!(verb, "spawn" | "view" | "library")
        };
        // Trying its own reference first, and then the library, is as good.
        let same = got == verb || verb == "library" && r.steps.iter().any(|s| s.verb == verb);
        let role = r.steps.first().map_or(true, |_| {
            verb != "spawn" || {
                let mut c = Crew::default();
                c.talk(&slm, Some(&d), q);
                c.agents.first().is_some_and(|x| rest.starts_with(x.role()))
            }
        });
        let all = same && role && (rest.is_empty() || rest.split(' ').all(mentions));
        n += 1;
        right += same as usize;
        exact += all as usize;
        let parsed = Session::new(&m).ask(q);
        let was = before(&Session::new(&m).understand(q));
        let _ = parsed;
        old += (was == want || was == verb && !matches!(verb, "find" | "rank" | "count")) as usize;
        if !all && args.get(2).is_some() && part == "odd" {
            println!(
                "{want:<28} {q}\n    → {got} [{detail}] {}",
                repx_assist::crew::plain(&r.parts)
            );
        }
    }
    println!(
        "{part} half: {exact} of {n} exactly right ({:.0}%), {right} the right kind of action; the older parser got {old}; {:.0} ms a question",
        exact as f64 / n as f64 * 100.0,
        t.elapsed().as_millis() as f64 / n as f64,
        part = args[1],
    );
}
