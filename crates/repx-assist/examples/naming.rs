//! Examine the larger model on names it has never seen.
//!
//! ```sh
//! cargo run --release -p repx-assist --example naming -- BRAIN SESSIONS.jsonl [MOST]
//! ```
//!
//! The sessions come from `harvest`, on libraries kept out of training. The
//! model reads a function whose name was hidden and suggests one. A name is
//! compared with the true one word by word: `append_right` and `list_append`
//! share one word of two.

use repx_assist::talker::{written, Said};
use repx_core::Json;
use repx_slm::brain::{Brain, Memory};
use std::collections::BTreeSet;

fn words(name: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut now = String::new();
    for c in name.chars().chain(['_']) {
        if !c.is_alphanumeric()
            || c.is_uppercase() && now.chars().last().is_some_and(char::is_lowercase)
        {
            if now.len() > 1 {
                out.insert(now.to_lowercase());
            }
            now.clear();
        }
        if c.is_alphanumeric() {
            now.push(c);
        }
    }
    out
}

/// The value of `"name"` in a call of `suggest_name`.
fn suggested(text: &str) -> Option<String> {
    let j = text
        .split("<tool_call>")
        .nth(1)?
        .split("</tool_call>")
        .next()?;
    let j = Json::parse(j.trim()).ok()?;
    Some(j.get("arguments")?.get("name")?.as_str()?.to_string())
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get() * 2 / 3);
    let b = Brain::read(std::fs::read(&a[0]).expect("file"), threads).expect("a model");
    let most = a.get(2).and_then(|n| n.parse().ok()).unwrap_or(usize::MAX);
    let (mut n, mut exact, mut shared, mut called) = (0, 0, 0.0, 0);
    let mut mem = Memory::default();
    for l in std::fs::read_to_string(&a[1]).expect("sessions").lines() {
        let j = Json::parse(l).expect("JSON");
        let turns: Vec<(String, String)> = j
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t.at(0).unwrap().as_str().unwrap().into(),
                    t.at(1).unwrap().as_str().unwrap().into(),
                )
            })
            .collect();
        let Some(k) = turns
            .iter()
            .position(|t| t.0 == "assistant" && t.1.contains("\"suggest_name\""))
        else {
            continue;
        };
        if n >= most {
            break;
        }
        let truth = suggested(&turns[k].1).expect("the true name");
        let said: Vec<Said> = turns[..k]
            .iter()
            .filter_map(|t| Said::by(&t.0, &t.1))
            .collect();
        let (mut ids, _) = written(&b, &turns[0].1, &said);
        // The call is begun for it, so that this measures naming alone.
        let begin = "<|im_start|>assistant\n<think>\n\n</think>\n\n";
        let function = turns[k]
            .1
            .split("\"function\": \"")
            .nth(1)
            .and_then(|t| t.split('"').next())
            .unwrap_or("");
        let start = format!("<tool_call>\n{{\"name\": \"suggest_name\", \"arguments\": {{\"function\": \"{function}\", \"name\": \"");
        ids.extend(b.vocab.encode(&format!("{begin}{start}"), true));
        let mut out = Vec::new();
        let mut s = b.hear(&mut mem, &ids, &|| true);
        while let Some(scores) = s.take().filter(|_| out.len() < 60) {
            let id = scores
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(b.1))
                .map_or(0, |x| x.0 as u32);
            out.extend(b.vocab.bytes(id));
            if out.contains(&b'"') {
                break;
            }
            s = b.next(&mut mem, id);
        }
        let name = String::from_utf8_lossy(&out)
            .split('"')
            .next()
            .unwrap_or("")
            .to_string();
        let (x, y) = (words(&truth), words(&name));
        let both = x.intersection(&y).count() as f32;
        n += 1;
        exact += (name == truth) as usize;
        called += (both > 0.0) as usize;
        shared += both / x.union(&y).count().max(1) as f32;
        if n <= 12 {
            println!("{truth:<40} {name}");
        }
    }
    println!(
        "{}: of {n} functions, {exact} named exactly ({:.0}%), {called} with a word in common ({:.0}%); words shared {:.0}%",
        b.name,
        exact as f32 / n as f32 * 100.0,
        called as f32 / n as f32 * 100.0,
        shared / n as f32 * 100.0
    );
}
