//! Claude in the workspace: chat, agents, and what happens without a
//! connection. It runs by itself because there is one connection for a whole
//! program.

use repx_assist::claude::{provide, Heard, NAME};
use repx_assist::{lessons, Workbench};
use repx_core::Json;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

const X64: &[u8] = include_bytes!("../../repx-core/tests/fixtures/mind_x64.o");

fn says(text: &str) -> Vec<Heard> {
    ends(
        &format!(r#"{{"type":"text","text":{}}}"#, Json::str(text)),
        "end_turn",
    )
}

fn does(name: &str, input: &str) -> Vec<Heard> {
    ends(
        &format!(r#"{{"type":"tool_use","id":"t","name":"{name}","input":{input}}}"#),
        "tool_use",
    )
}

fn ends(block: &str, stop: &str) -> Vec<Heard> {
    [
        r#"{"type":"message_start","message":{"model":"claude-opus-5-5","usage":{"input_tokens":1000}}}"#.to_string(),
        format!(r#"{{"type":"content_block_start","index":0,"content_block":{block}}}"#),
        format!(r#"{{"type":"message_delta","delta":{{"stop_reason":"{stop}"}},"usage":{{"output_tokens":50}}}}"#),
        r#"{"type":"message_stop"}"#.to_string(),
    ]
    .into_iter()
    .map(Heard::Event)
    .collect()
}

/// Connect someone who gives these replies in turn. Returns how often they
/// were asked.
fn connect(replies: Vec<Vec<Heard>>) -> Arc<Mutex<usize>> {
    let count = Arc::new(Mutex::new(0));
    let (n, left) = (count.clone(), Mutex::new(replies.into_iter()));
    provide(Some(Arc::new(move |_| {
        *n.lock().unwrap() += 1;
        let (tx, rx) = channel();
        for h in left.lock().unwrap().next().expect("asked too often") {
            let _ = tx.send(h);
        }
        rx
    })));
    count
}

fn call(w: &mut Workbench, r: &str) -> Json {
    let j = w.call(&Json::parse(r).unwrap());
    assert!(j.get("error").is_none(), "{r}: {j}");
    j
}

fn chat(w: &mut Workbench, text: &str) -> Json {
    let mut j = call(w, &format!(r#"{{"do":"chat","text":"{text}"}}"#));
    while j.get("more").and_then(Json::as_bool) == Some(true) {
        j = call(w, r#"{"do":"chat","act":"more"}"#);
    }
    j
}

fn agents(w: &mut Workbench, r: &str) -> Json {
    let mut j = call(w, r);
    while j.get("busy").and_then(Json::as_bool) == Some(true) {
        j = call(w, r#"{"do":"crew","act":"tick"}"#);
    }
    j
}

fn words(j: &Json) -> String {
    let parts = j.get("parts").and_then(Json::as_array).unwrap();
    parts.iter().filter_map(|p| p.get("t")?.as_str()).collect()
}

fn list<'j>(j: &'j Json, k: &str) -> &'j [Json] {
    j.get(k).and_then(Json::as_array).unwrap_or(&[])
}

fn text<'j>(j: &'j Json, k: &str) -> &'j str {
    j.get(k).and_then(Json::as_str).unwrap_or("")
}

#[test]
fn claude_answers_when_it_is_on_and_the_local_model_otherwise() {
    let mut w = Workbench::open("a.o", X64, None).unwrap();

    // Off until somebody provides a connection.
    assert_eq!(text(&chat(&mut w, "does it use the network?"), "by"), "");

    let asked = connect(vec![
        does("read_function", r#"{"function":"call_home"}"#),
        says("Yes, `call_home` does."),
        does(
            "suggest_name",
            r#"{"function":"serve","name":"run_server","reason":"it listens"}"#,
        ),
        says("Named."),
    ]);
    let j = chat(&mut w, "does it phone home?");
    assert_eq!(
        (text(&j, "by"), words(&j).as_str()),
        (NAME, "Yes, call_home does.")
    );
    assert!(
        list(&j, "parts").iter().any(|p| p.get("a").is_some()),
        "{j}"
    );
    assert_eq!(text(&list(&j, "steps")[0], "what"), "Read call_home");
    assert!(matches!(j.get("cost"), Some(Json::F64(c)) if *c > 0.0));
    // Sums need nobody, and reading ahead would cost money.
    assert_eq!(text(&chat(&mut w, "what is 12 * 12?"), "by"), "");
    let warm = call(&mut w, r#"{"do":"chat","act":"warm"}"#);
    assert_eq!(warm.get("more").and_then(Json::as_bool), Some(false));
    assert_eq!(*asked.lock().unwrap(), 2);

    // A name of Claude's is applied when a person approves it, and isn't
    // turned into a lesson for the local model. Neither is its answer.
    chat(&mut w, "name serve");
    let j = call(&mut w, r#"{"do":"crew","act":"list"}"#);
    assert_eq!(list(&j, "proposals").len(), 1);
    call(&mut w, r#"{"do":"crew","act":"approve"}"#);
    let j = call(
        &mut w,
        r#"{"do":"list","what":"functions","filter":"run_server"}"#,
    );
    assert_eq!(list(&j, "rows").len(), 1);
    assert_eq!(lessons::count().1, 0);

    // An agent somebody asks for is Claude; one that starts by itself isn't.
    let asked = connect(vec![
        does("overview", "{}"),
        does("callers", r#"{"function":"connect"}"#),
        says("It connects out in `call_home`."),
    ]);
    let j = agents(
        &mut w,
        r#"{"do":"crew","act":"new","role":"network","goal":""}"#,
    );
    let a = &list(&j, "agents")[0];
    assert_eq!((text(a, "by"), text(a, "phase")), (NAME, "done"));
    assert_eq!((list(a, "steps").len(), *asked.lock().unwrap()), (2, 3));
    let j = agents(
        &mut w,
        r#"{"do":"crew","act":"new","role":"lead","goal":"","local":true}"#,
    );
    let new = &list(&j, "agents")[1..];
    assert!(!new.is_empty() && new.iter().all(|a| text(a, "by").is_empty()));
    assert_eq!(*asked.lock().unwrap(), 3);

    // Without a connection a model on this computer answers, and says so.
    connect(vec![
        vec![Heard::Lost("no internet".into())],
        vec![Heard::Lost("no internet".into())],
    ]);
    let j = chat(&mut w, "who calls connect?");
    let first = text(&list(&j, "steps")[0], "what").to_string();
    assert!(
        first.contains("no internet") && first.contains("this computer"),
        "{first}"
    );
    assert!(words(&j).contains("call_home"), "{}", words(&j));
    let j = agents(
        &mut w,
        r#"{"do":"crew","act":"new","role":"network","goal":""}"#,
    );
    let a = list(&j, "agents").last().unwrap();
    assert_eq!((text(a, "by"), text(a, "phase")), ("", "done"));
    assert!(!list(a, "report").is_empty() && list(a, "steps").len() > 1);

    // Switched off in the middle, it stops there.
    connect(vec![vec![Heard::Event(
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"Well"}}"#
            .into(),
    )]]);
    // The sender is gone, so this is a broken connection rather than a wait.
    let j = chat(&mut w, "go on");
    assert!(words(&j).contains("broke off"), "{j}");
    provide(None);
    assert_eq!(text(&chat(&mut w, "does it use the network?"), "by"), "");
}
