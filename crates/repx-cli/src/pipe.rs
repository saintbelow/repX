//! `repx pipe FILE`: every workbench request, one JSON line in, one out, for
//! scripts in any language (clients/python/repx.py is one). A line is a
//! request as the GUI sends it, `{"do":"functions"}`, or JSON-RPC 2.0,
//! `{"jsonrpc":"2.0","id":1,"method":"rename","params":{…}}`. Names, comments
//! and types are kept with the file, as in the GUI.

use crate::Args;
use repx_core::Json;
use std::io::{BufRead, Write};
use std::process::ExitCode;

pub fn run(bytes: &[u8], args: &Args) -> ExitCode {
    let title = args.at(1).unwrap_or("file").to_string();
    let mut w = match crate::gui::load(&title, bytes, Some(args)) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("repx pipe: {e}");
            return ExitCode::from(2);
        }
    };
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = answer(&mut w, &line);
        if writeln!(out, "{reply}").and_then(|_| out.flush()).is_err() {
            break;
        }
        if w.take_edited() {
            if let Err(e) = w.project.save() {
                eprintln!("repx pipe: couldn't keep the edit: {e}");
            }
        }
    }
    ExitCode::SUCCESS
}

/// One request's reply, as JSON-RPC when it came that way.
pub fn answer(w: &mut repx_assist::workbench::Workbench, line: &str) -> Json {
    let req = match Json::parse(line) {
        Ok(j) => j,
        Err(e) => return rpc_error(Json::Null, -32700, &format!("not JSON: {e}")),
    };
    if req.get("jsonrpc").is_none() {
        return w.call(&req);
    }
    let id = req.get("id").cloned().unwrap_or(Json::Null);
    let Some(method) = req.get("method").and_then(Json::as_str) else {
        return rpc_error(id, -32600, "no method");
    };
    let mut fields = vec![("do".to_string(), Json::str(method))];
    match req.get("params") {
        Some(Json::Object(p)) => fields.extend(p.iter().filter(|(k, _)| k != "do").cloned()),
        None | Some(Json::Null) => {}
        Some(_) => return rpc_error(id, -32602, "params must be an object"),
    }
    let reply = w.call(&Json::Object(fields));
    if let Some(e) = reply.get("error").and_then(Json::as_str) {
        return rpc_error(id, -32000, e);
    }
    Json::Object(vec![
        ("jsonrpc".into(), Json::str("2.0")),
        ("id".into(), id),
        ("result".into(), reply),
    ])
}

fn rpc_error(id: Json, code: i64, message: &str) -> Json {
    Json::Object(vec![
        ("jsonrpc".into(), Json::str("2.0")),
        ("id".into(), id),
        (
            "error".into(),
            Json::Object(vec![
                ("code".into(), Json::F64(code as f64)),
                ("message".into(), Json::str(message)),
            ]),
        ),
    ])
}
