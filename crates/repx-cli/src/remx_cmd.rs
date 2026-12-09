//! `repx models` · `repx ask` · `repx chat` · `repx remember` · `repx memory`
//!
//! remX — repX's own engine — answering in this process, plus the memory
//! the analyst builds up. Model output is always presented as proposals.

use crate::{design, Args};
use remx::catalog;
use remx::chat::{Message, Role, Stats};
use repx_assist::local::{Event, Local};
use repx_assist::memory::{Memory, Note};
use repx_assist::prompt::{self, Budget, FILE_RULES, REMX_SYSTEM};
use repx_core::Json;
use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

fn err(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{} {msg}", design::paint_err("err", "error:"));
    ExitCode::FAILURE
}

fn gb(n: u64) -> String {
    if n >= 1 << 30 {
        format!("{:.1} GB", n as f64 / (1u64 << 30) as f64)
    } else {
        format!("{} MB", n >> 20)
    }
}

/// The model spec from flags/env: `--model`, `$REPX_MODEL`, else `auto`.
pub fn model_spec(args: &Args) -> String {
    args.model
        .clone()
        .or_else(|| std::env::var("REPX_MODEL").ok())
        .unwrap_or_else(|| "auto".into())
}

/// Load remX for `spec` with the CLI's knobs applied.
pub fn load(args: &Args, spec: &str) -> Result<Local, String> {
    let entry = catalog::resolve(spec)?;
    let threads = args.threads.unwrap_or_else(Local::default_threads);
    let ctx = args.ctx.unwrap_or(8192);
    let name = entry.name.clone();
    let rx = design::spin_while(&format!("loading remX · {name}"), || {
        remx::Remx::open(&entry.path, threads)
    })
    .map_err(|e| format!("{name}: {e}"))?;
    if let Some(mem) = catalog::total_memory() {
        if entry.size > mem / 100 * 70 {
            eprintln!(
                "{} {} is {} of {} RAM: with other apps open, parts of it will be re-read from disk and generation slows down",
                design::paint_err("warn", "memory  :"),
                name,
                gb(entry.size),
                gb(mem)
            );
        }
    }
    remx::quant::set_precise(args.precise);
    let mut local = Local::new(rx, name, ctx);
    local.params.max_tokens = args.max.unwrap_or(1024);
    if let Some(t) = args.temp {
        local.params.sampler.temperature = t;
    }
    if let Some(s) = args.seed {
        local.params.sampler.seed = s;
    }
    Ok(local)
}

fn hash_hex(bytes: &[u8]) -> String {
    format!("0x{:016x}", repx_asm::fnv1a64(bytes))
}

/// FACTS/FINDINGS/STRINGS for `path` with `question` as the request.
fn file_prompt(path: &str, bytes: &[u8], question: &str) -> String {
    let ins = repx_core::inspect(bytes);
    let found = repx_core::strings::extract(bytes, 5);
    let findings = repx_assist::analyze(&ins, &found);
    let ident = repx_core::ident::identify(bytes, &ins);
    prompt::build_prompt_with(
        path,
        &ins,
        &found,
        &findings,
        Some(&ident),
        Some(question),
        Budget::default(),
    )
    .user
}

/// Streams model output: text to stdout, prompt progress to stderr.
struct Printer {
    tty: bool,
    progress_shown: bool,
    started: std::time::Instant,
}

impl Printer {
    fn new() -> Printer {
        Printer {
            tty: std::io::stderr().is_terminal(),
            progress_shown: false,
            started: std::time::Instant::now(),
        }
    }

    fn event(&mut self, e: Event<'_>) -> bool {
        match e {
            Event::Prefill { done, total } => {
                if self.tty {
                    eprint!(
                        "\r{} {done}/{total} tokens {}",
                        design::paint_err("accent", "reading prompt"),
                        design::paint_err(
                            "muted",
                            &format!("{}s", self.started.elapsed().as_secs())
                        )
                    );
                    self.progress_shown = true;
                }
            }
            Event::Text(t) => {
                if self.progress_shown {
                    eprint!("\r\x1b[2K");
                    self.progress_shown = false;
                }
                print!("{t}");
                let _ = std::io::stdout().flush();
            }
        }
        true
    }
}

fn stats_line(label: &str, st: &Stats) -> String {
    let fresh = st.prompt_tokens - st.cached_tokens;
    let cached = if st.cached_tokens > 0 {
        format!(" (+{} cached)", st.cached_tokens)
    } else {
        String::new()
    };
    format!(
        "remX · {label} · read {fresh} tokens{cached} in {:.1}s · wrote {} at {:.1} tok/s{}",
        st.prefill_ms / 1000.0,
        st.gen_tokens,
        st.decode_tps(),
        match st.stop {
            "length" => " · stopped at --max",
            "context" => " · context window full",
            "cancelled" => " · cancelled",
            _ => "",
        }
    )
}

fn stats_json(st: &Stats) -> Json {
    Json::Object(vec![
        ("prompt_tokens".into(), Json::U64(st.prompt_tokens as u64)),
        ("cached_tokens".into(), Json::U64(st.cached_tokens as u64)),
        ("gen_tokens".into(), Json::U64(st.gen_tokens as u64)),
        ("prefill_ms".into(), Json::F64(st.prefill_ms)),
        ("decode_ms".into(), Json::F64(st.decode_ms)),
        ("stop".into(), Json::str(st.stop)),
    ])
}

fn confirm(question: &str) -> bool {
    eprint!("{} ", design::paint_err("accent", question));
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).is_ok() && matches!(line.trim(), "y" | "Y" | "yes")
}

/// `repx models`: what remX can run, by tier.
pub fn run_models(args: &Args) -> ExitCode {
    let entries = catalog::scan();
    let infos: Vec<_> = entries
        .iter()
        .map(|e| (e, catalog::info(&e.path)))
        .collect();
    let default = catalog::resolve("auto").ok().map(|e| e.path);
    if args.json {
        let rows = infos
            .iter()
            .map(|(e, i)| {
                let mut f = vec![
                    ("name".into(), Json::str(e.name.clone())),
                    ("path".into(), Json::str(e.path.display().to_string())),
                    ("size".into(), Json::U64(e.size)),
                    ("source".into(), Json::str(e.source)),
                    (
                        "default".into(),
                        Json::Bool(default.as_ref() == Some(&e.path)),
                    ),
                ];
                match i {
                    Ok(i) => f.extend([
                        ("tier".into(), Json::str(i.tier.name())),
                        ("arch".into(), Json::str(i.arch.clone())),
                        ("params".into(), Json::U64(i.params)),
                        ("quant".into(), Json::str(i.quant.clone())),
                        ("context".into(), Json::U64(i.ctx)),
                        ("runnable".into(), Json::Bool(i.unsupported.is_none())),
                        (
                            "unsupported".into(),
                            i.unsupported.clone().map_or(Json::Null, Json::Str),
                        ),
                    ]),
                    Err(err) => f.push(("error".into(), Json::str(err.to_string()))),
                }
                Json::Object(f)
            })
            .collect();
        println!(
            "{}",
            Json::Object(vec![("models".into(), Json::Array(rows))]).to_string_pretty(2)
        );
        return ExitCode::SUCCESS;
    }
    let field = |k: &str| design::paint("accent", k);
    let dirs: Vec<String> = catalog::repx_dirs()
        .iter()
        .map(|d| d.display().to_string())
        .collect();
    println!(
        "{} {} found {}",
        field("models  :"),
        entries.len(),
        design::paint(
            "muted",
            &format!("(GGUF in {} and Ollama's store)", dirs.join(", "))
        )
    );
    if entries.is_empty() {
        println!(
            "{}",
            design::paint(
                "muted",
                "          put a .gguf there (e.g. Qwen3-0.6B-Q8_0.gguf from huggingface.co/Qwen) or `ollama pull qwen3:0.6b`"
            )
        );
        return ExitCode::SUCCESS;
    }
    println!(
        "{}",
        design::paint(
            "accent2",
            &format!(
                "  {:<6} {:>7}  {:<9} {:<7} {:>8}  {}",
                "tier", "params", "arch", "quant", "size", "name"
            )
        )
    );
    for (e, i) in &infos {
        let mark = if default.as_ref() == Some(&e.path) {
            "*"
        } else {
            " "
        };
        match i {
            Ok(i) => println!(
                "{mark} {:<6} {:>7}  {:<9} {:<7} {:>8}  {}{}",
                i.tier.name(),
                remx::human(i.params),
                i.arch,
                i.quant,
                gb(e.size),
                e.name,
                i.unsupported
                    .as_ref()
                    .map(|u| design::paint("warn", &format!("  (not runnable yet: {u})")))
                    .unwrap_or_default()
            ),
            Err(err) => println!(
                "{mark} {:<6} {:>7}  {:<9} {:<7} {:>8}  {}  {}",
                "?",
                "?",
                "?",
                "?",
                gb(e.size),
                e.name,
                design::paint("err", &err.to_string())
            ),
        }
    }
    let ram = catalog::total_memory()
        .map(gb)
        .unwrap_or_else(|| "?".into());
    println!(
        "{}",
        design::paint(
            "muted",
            &format!(
                "* = default (`auto`: the largest runnable model within 85% of {ram} RAM). Pick with --model <name|path|nano|small|base|large>."
            )
        )
    );
    ExitCode::SUCCESS
}

fn question_from(args: &Args) -> Option<String> {
    let q = args.positional[1..].join(" ");
    if !q.trim().is_empty() {
        return Some(q);
    }
    if !std::io::stdin().is_terminal() {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut s);
        if !s.trim().is_empty() {
            return Some(s);
        }
    }
    None
}

/// The first messages, plus (path, content hash) of the file they're about.
type Opening = (Vec<Message>, Option<(String, String)>);

/// The opening messages: persona (+ file rules) + recalled memory, then the
/// first question (with the file's facts when `--file` is given).
fn opening(args: &Args, question: &str, mem: &Memory) -> Result<Opening, ExitCode> {
    let (user, file) = match &args.file {
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| err(format!("cannot read {path}: {e}")))?;
            (
                file_prompt(path, &bytes, question),
                Some((path.clone(), hash_hex(&bytes))),
            )
        }
        None => (question.to_string(), None),
    };
    let hash = file.as_ref().map(|f| f.1.as_str());
    let base = if file.is_some() {
        format!("{REMX_SYSTEM}\n\n{FILE_RULES}")
    } else {
        REMX_SYSTEM.to_string()
    };
    let system = prompt::with_memory(&base, &mem.context(question, hash, 2500));
    Ok((
        vec![
            Message::new(Role::System, system),
            Message::new(Role::User, user),
        ],
        file,
    ))
}

/// `repx ask <question…> [--file F]`: one answer, streamed.
pub fn run_ask(args: &Args) -> ExitCode {
    let Some(question) = question_from(args) else {
        return err("usage: repx ask <question…> [--file <binary>] [--model M] [--max N] [--save]");
    };
    let mut mem = Memory::load(&Memory::default_path());
    let (msgs, file) = match opening(args, &question, &mem) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let local = match load(args, &model_spec(args)) {
        Ok(l) => l,
        Err(e) => return err(e),
    };
    if args.json {
        return match local.stream(&msgs, &mut |_| true) {
            Ok((text, st)) => {
                let out = Json::Object(vec![
                    ("model".into(), Json::str(local.label.clone())),
                    ("engine".into(), Json::str(local.rx.describe())),
                    ("question".into(), Json::str(question)),
                    (
                        "answer".into(),
                        Json::str(repx_assist::client::strip_think(&text)),
                    ),
                    ("stats".into(), stats_json(&st)),
                ]);
                println!("{}", out.to_string_pretty(2));
                ExitCode::SUCCESS
            }
            Err(e) => err(e),
        };
    }
    eprintln!(
        "{} {} {}",
        design::paint_err("accent", "remX    :"),
        local.label,
        design::paint_err(
            "muted",
            &format!("({} · offline · proposals only)", local.tier.name())
        )
    );
    let mut p = Printer::new();
    let (text, st) = match local.stream(&msgs, &mut |e| p.event(e)) {
        Ok(v) => v,
        Err(e) => return err(e),
    };
    println!();
    eprintln!(
        "{}",
        design::paint_err("muted", &stats_line(&local.label, &st))
    );
    if args.save {
        let ok =
            !std::io::stdin().is_terminal() || confirm("save this answer to remX memory? [y/N]");
        if ok {
            let note = Note {
                id: 0,
                at: 0,
                text: repx_assist::client::strip_think(&text),
                question: Some(question),
                file: file.as_ref().map(|f| f.0.clone()),
                hash: file.map(|f| f.1),
            };
            match mem.add(note) {
                Ok(id) => eprintln!(
                    "{} #{id} in {}",
                    design::paint_err("accent", "saved   :"),
                    mem.path().display()
                ),
                Err(e) => return err(format!("couldn't save: {e}")),
            }
        }
    }
    ExitCode::SUCCESS
}

/// `repx chat [--file F]`: a conversation; the KV cache carries over turns.
pub fn run_chat(args: &Args) -> ExitCode {
    let mut mem = Memory::load(&Memory::default_path());
    let local = match load(args, &model_spec(args)) {
        Ok(l) => l,
        Err(e) => return err(e),
    };
    let tty = std::io::stdin().is_terminal();
    println!(
        "{} {} {}",
        design::paint("accent", "remX ›"),
        local.rx.describe(),
        design::paint("muted", "— offline. /help for commands, /exit to leave.")
    );
    let mut msgs: Vec<Message> = Vec::new();
    let mut file: Option<(String, String)> = None;
    let mut last_qa: Option<(String, String)> = None;
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    loop {
        if tty {
            print!("{} ", design::paint("accent2", "you ›"));
            let _ = std::io::stdout().flush();
        }
        let Some(Ok(line)) = lines.next() else { break };
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        match line.split_whitespace().next().unwrap_or("") {
            "/exit" | "/quit" => break,
            "/help" => {
                println!("  /reset          new conversation\n  /save           keep the last answer in remX memory\n  /remember TEXT  save a note to remX memory\n  /exit           leave");
                continue;
            }
            "/reset" => {
                msgs.clear();
                local.reset();
                println!("{}", design::paint("muted", "  (new conversation)"));
                continue;
            }
            "/save" => {
                match last_qa.take() {
                    Some((q, a)) => {
                        let note = Note {
                            id: 0,
                            at: 0,
                            text: a,
                            question: Some(q),
                            file: file.as_ref().map(|f| f.0.clone()),
                            hash: file.as_ref().map(|f| f.1.clone()),
                        };
                        match mem.add(note) {
                            Ok(id) => {
                                println!("{}", design::paint("muted", &format!("  saved as #{id}")))
                            }
                            Err(e) => println!("  couldn't save: {e}"),
                        }
                    }
                    None => println!("{}", design::paint("muted", "  nothing to save yet")),
                }
                continue;
            }
            "/remember" => {
                let text = line["/remember".len()..].trim().to_string();
                if text.is_empty() {
                    println!("  /remember <note>");
                    continue;
                }
                let note = Note {
                    id: 0,
                    at: 0,
                    text,
                    question: None,
                    file: file.as_ref().map(|f| f.0.clone()),
                    hash: file.as_ref().map(|f| f.1.clone()),
                };
                match mem.add(note) {
                    Ok(id) => {
                        println!("{}", design::paint("muted", &format!("  remembered #{id}")))
                    }
                    Err(e) => println!("  couldn't save: {e}"),
                }
                continue;
            }
            _ => {}
        }
        if msgs.is_empty() {
            match opening(args, &line, &mem) {
                Ok((m, f)) => {
                    msgs = m;
                    file = f;
                }
                Err(c) => return c,
            }
        } else {
            msgs.push(Message::new(Role::User, line.clone()));
        }
        print!("{} ", design::paint("accent", "remX ›"));
        let _ = std::io::stdout().flush();
        let mut p = Printer::new();
        match local.stream(&msgs, &mut |e| p.event(e)) {
            Ok((text, st)) => {
                println!();
                eprintln!(
                    "{}",
                    design::paint_err("muted", &stats_line(&local.label, &st))
                );
                let answer = repx_assist::client::strip_think(&text);
                msgs.push(Message::new(Role::Assistant, answer.clone()));
                last_qa = Some((line, answer));
            }
            Err(e) => {
                println!();
                eprintln!("{} {e}", design::paint_err("err", "error:"));
                msgs.pop();
            }
        }
    }
    ExitCode::SUCCESS
}

/// `repx remember <note…> [--file F]`
pub fn run_remember(args: &Args) -> ExitCode {
    let text = args.positional[1..].join(" ");
    if text.trim().is_empty() {
        return err("usage: repx remember <note…> [--file <binary it's about>]");
    }
    let (file, hash) = match &args.file {
        Some(p) => match std::fs::read(p) {
            Ok(b) => (Some(p.clone()), Some(hash_hex(&b))),
            Err(e) => return err(format!("cannot read {p}: {e}")),
        },
        None => (None, None),
    };
    let mut mem = Memory::load(&Memory::default_path());
    match mem.add(Note {
        id: 0,
        at: 0,
        text,
        question: None,
        file,
        hash,
    }) {
        Ok(id) => {
            println!(
                "{} #{id} {}",
                design::paint("accent", "remembered:"),
                design::paint("muted", &mem.path().display().to_string())
            );
            ExitCode::SUCCESS
        }
        Err(e) => err(format!("couldn't save: {e}")),
    }
}

/// `repx memory [--forget N] [--export FILE] [--json]`
pub fn run_memory(args: &Args) -> ExitCode {
    let mut mem = Memory::load(&Memory::default_path());
    if let Some(id) = args.forget {
        return match mem.forget(id) {
            Ok(true) => {
                println!("forgot #{id}");
                ExitCode::SUCCESS
            }
            Ok(false) => err(format!("no note #{id}")),
            Err(e) => err(e),
        };
    }
    if let Some(path) = &args.export {
        return match std::fs::write(path, mem.export(REMX_SYSTEM)) {
            Ok(()) => {
                let qa = mem.notes.iter().filter(|n| n.question.is_some()).count();
                println!(
                    "exported {} records ({qa} Q&A as chat messages, {} notes as text) to {path}\n{}",
                    mem.notes.len(),
                    mem.notes.len() - qa,
                    design::paint("muted", "chat-format JSONL: ready for a LoRA fine-tune of the base model (e.g. with unsloth or llama.cpp)")
                );
                ExitCode::SUCCESS
            }
            Err(e) => err(format!("{path}: {e}")),
        };
    }
    if args.json {
        let rows = mem
            .notes
            .iter()
            .map(|n| {
                Json::Object(vec![
                    ("id".into(), Json::U64(n.id)),
                    ("at".into(), Json::U64(n.at)),
                    (
                        "question".into(),
                        n.question.clone().map_or(Json::Null, Json::Str),
                    ),
                    ("text".into(), Json::str(n.text.clone())),
                    ("file".into(), n.file.clone().map_or(Json::Null, Json::Str)),
                    ("hash".into(), n.hash.clone().map_or(Json::Null, Json::Str)),
                ])
            })
            .collect();
        println!(
            "{}",
            Json::Object(vec![
                ("path".into(), Json::str(mem.path().display().to_string())),
                ("notes".into(), Json::Array(rows))
            ])
            .to_string_pretty(2)
        );
        return ExitCode::SUCCESS;
    }
    println!(
        "{} {} notes in {}",
        design::paint("accent", "memory  :"),
        mem.notes.len(),
        mem.path().display()
    );
    for n in &mem.notes {
        let about = n
            .file
            .as_deref()
            .map(|f| design::paint("muted", &format!(" [{f}]")))
            .unwrap_or_default();
        let clip = |s: &str| {
            if s.chars().count() > 100 {
                format!("{}…", s.chars().take(99).collect::<String>())
            } else {
                s.to_string()
            }
        };
        match &n.question {
            Some(q) => println!(
                "  #{:<4} Q {}{about}\n        A {}",
                n.id,
                clip(q),
                clip(&n.text.replace('\n', " "))
            ),
            None => println!("  #{:<4} {}{about}", n.id, clip(&n.text.replace('\n', " "))),
        }
    }
    if mem.notes.is_empty() {
        println!(
            "{}",
            design::paint(
                "muted",
                "          `repx remember <note>` or `repx ask … --save` to teach remX"
            )
        );
    }
    ExitCode::SUCCESS
}
