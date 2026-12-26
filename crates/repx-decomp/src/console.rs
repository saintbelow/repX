// Ported from Ghidra 12.0.3's interface.cc (IfaceStatus command matching
// and mainloop) and ifacedecomp.cc (the decompiler's console commands)
// (Apache-2.0); see third_party/ghidra/NOTICE.
//! Ghidra's decompiler console: the commands its datatests script. A
//! command matches as Ghidra's does (each word may be abbreviated), and a
//! command that is not ported yet fails the way an unknown one does, so a
//! script that needs it stops, as Ghidra's would on an error.

use crate::address::*;
use crate::arch::Architecture;
use crate::coreaction::root_action;
use crate::flow::ovr;
use crate::funcdata::{Error, Funcdata};
use std::rc::Rc;

/// Every command Ghidra's console registers (`registerCommands`), sorted
/// as `IfaceStatus` sorts them.
const COMMANDS: &[&[&str]] = &[
    &["//"],
    &["#"],
    &["%"],
    &["quit"],
    &["history"],
    &["openfile", "write"],
    &["openfile", "append"],
    &["closefile"],
    &["echo"],
    &["source"],
    &["option"],
    &["parse", "file"],
    &["parse", "line"],
    &["adjust", "vma"],
    &["load", "function"],
    &["load", "addr"],
    &["read", "symbols"],
    &["clear", "architecture"],
    &["map", "address"],
    &["map", "hash"],
    &["map", "param"],
    &["map", "return"],
    &["map", "function"],
    &["map", "externalref"],
    &["map", "label"],
    &["map", "convert"],
    &["map", "unionfacet"],
    &["disassemble"],
    &["decompile"],
    &["dump"],
    &["binary"],
    &["force", "goto"],
    &["force", "varnode"],
    &["force", "datatype"],
    &["override", "prototype"],
    &["override", "jumptable"],
    &["override", "flow"],
    &["deadcode", "delay"],
    &["global", "add"],
    &["global", "remove"],
    &["global", "spaces"],
    &["global", "registers"],
    &["graph", "dataflow"],
    &["graph", "controlflow"],
    &["graph", "dom"],
    &["print", "language"],
    &["print", "C"],
    &["print", "C", "flat"],
    &["print", "C", "globals"],
    &["print", "C", "types"],
    &["print", "C", "xml"],
    &["print", "parammeasures"],
    &["produce", "C"],
    &["produce", "prototypes"],
    &["print", "raw"],
    &["print", "inputs"],
    &["print", "inputs", "all"],
    &["list", "action"],
    &["list", "override"],
    &["list", "prototypes"],
    &["set", "context"],
    &["set", "track"],
    &["break", "start"],
    &["break", "action"],
    &["print", "spaces"],
    &["print", "high"],
    &["print", "tree", "varnode"],
    &["print", "tree", "block"],
    &["print", "localrange"],
    &["print", "map"],
    &["print", "varnode"],
    &["print", "cover", "high"],
    &["print", "cover", "varnode"],
    &["print", "cover", "varnodehigh"],
    &["print", "extrapop"],
    &["print", "actionstats"],
    &["reset", "actionstats"],
    &["count", "pcode"],
    &["type", "varnode"],
    &["name", "varnode"],
    &["rename"],
    &["retype"],
    &["remove"],
    &["isolate"],
    &["prototype", "lock"],
    &["prototype", "unlock"],
    &["comment", "instruction"],
    &["duplicate", "hash"],
    &["callgraph", "build"],
    &["callgraph", "build", "quick"],
    &["callgraph", "dump"],
    &["callgraph", "load"],
    &["callgraph", "list"],
    &["fixup", "call"],
    &["fixup", "callother"],
    &["fixup", "apply"],
    &["volatile"],
    &["readonly"],
    &["pointer", "setting"],
];

fn sorted_commands() -> Vec<&'static [&'static str]> {
    let mut v: Vec<&'static [&'static str]> = COMMANDS.to_vec();
    v.sort();
    v
}

/// As `IfaceStatus::expandCom` and `runCommand`: the command a line names
/// and the rest of the line, or the console's error message.
pub fn match_command(line: &str) -> Result<Option<(Vec<&'static str>, String)>, String> {
    let list = sorted_commands();
    let (mut first, mut last) = (0usize, list.len());
    let mut expand: Vec<String> = Vec::new();
    let mut rest = line.trim_start();
    let mut res = true;
    let mut pos = 0usize;
    let matched: i64 = loop {
        rest = rest.trim_start();
        if first + 1 == last {
            if rest.is_empty() {
                while pos < list[first].len() {
                    expand.push(list[first][pos].to_string());
                    pos += 1;
                }
            }
            if list[first].len() == pos {
                break 1;
            }
        }
        if !res {
            break if !rest.is_empty() {
                (last - first) as i64
            } else {
                first as i64 - last as i64
            };
        }
        if rest.is_empty() {
            break if expand.is_empty() {
                first as i64 - last as i64
            } else {
                (last - first) as i64
            };
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let tok = &rest[..end];
        rest = &rest[end..];
        expand.push(tok.to_string());
        // restrictCom: commands whose words start with the typed ones.
        let nf = (first..last)
            .find(|&k| prefix_cmp(list[k], &expand) != std::cmp::Ordering::Less)
            .unwrap_or(last);
        let nl = (nf..last)
            .find(|&k| prefix_cmp(list[k], &expand) == std::cmp::Ordering::Greater)
            .unwrap_or(last);
        first = nf;
        last = nl;
        if first == last {
            break 0;
        }
        let a = list[first].get(pos).copied().unwrap_or("");
        let b = list[last - 1].get(pos).copied().unwrap_or("");
        let (m, ok) = maxmatch(a, b);
        res = ok;
        *expand.last_mut().unwrap() = m;
        pos += 1;
    };
    if matched == 0 {
        return Err("ERROR: Invalid command".into());
    }
    if expand.is_empty() {
        return Ok(None);
    }
    if matched > 1 && list[first].len() != expand.len() {
        return Err("ERROR: Incomplete command".into());
    }
    if matched < 0 {
        return Err("ERROR: Incomplete command".into());
    }
    Ok(Some((list[first].to_vec(), rest.trim_start().to_string())))
}

/// Compare a command with typed words, each typed word standing for every
/// word it begins (as `restrictCom`'s bounds do).
fn prefix_cmp(cmd: &[&str], typed: &[String]) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    for (i, t) in typed.iter().enumerate() {
        let Some(w) = cmd.get(i) else { return Less };
        if i + 1 == typed.len() {
            if w.starts_with(t.as_str()) {
                return Equal;
            }
            return w.cmp(&t.as_str());
        }
        match w.cmp(&t.as_str()) {
            Equal => continue,
            o => return o,
        }
    }
    Equal
}

fn maxmatch(a: &str, b: &str) -> (String, bool) {
    let mut res = String::new();
    for (x, y) in a.chars().zip(b.chars()) {
        if x == y {
            res.push(x);
        } else {
            return (res, false);
        }
    }
    (res, true)
}

/// The console's state (`IfaceDecompData` and `IfaceStatus`).
pub struct Console {
    pub glb: Rc<Architecture>,
    pub fd: Option<Funcdata>,
    /// Function bodies already followed, kept between commands.
    pub functions: Vec<Funcdata>,
    /// What commands print to the console (`optr`).
    pub out: String,
    /// What print commands write (`fileoptr`): what datatests match.
    pub bulk: String,
    pub done: bool,
    pub in_error: bool,
    /// The action group decompiling runs ("decompile" normally).
    pub current: String,
    pub flow_overrides: Vec<(Address, Address, u32)>,
    /// Cut the root action after this member (a development aid).
    pub stop_after: Option<String>,
}

/// Why a command failed, as the console reports it.
enum CmdError {
    Parse(String),
    Exec(String),
    Lowlevel(String),
}

impl From<Error> for CmdError {
    fn from(e: Error) -> CmdError {
        CmdError::Lowlevel(e.0)
    }
}

impl Console {
    pub fn new(glb: Rc<Architecture>) -> Console {
        Console {
            glb,
            fd: None,
            functions: Vec::new(),
            out: String::new(),
            bulk: String::new(),
            done: false,
            in_error: false,
            current: "decompile".into(),
            flow_overrides: Vec::new(),
            stop_after: None,
        }
    }

    /// As Ghidra's `mainloop` with errors ending the script
    /// (`setErrorIsDone(true)`).
    pub fn run(&mut self, commands: &[String]) {
        for line in commands {
            if self.done {
                break;
            }
            self.out.push_str("> ");
            match match_command(line) {
                Err(msg) => {
                    self.out.push_str(&msg);
                    self.out.push('\n');
                }
                Ok(None) => {}
                Ok(Some((cmd, args))) => {
                    if let Err(e) = self.execute(&cmd, &args) {
                        let msg = match e {
                            CmdError::Parse(m) => format!("Command parsing error: {m}"),
                            CmdError::Exec(m) => format!("Execution error: {m}"),
                            CmdError::Lowlevel(m) => format!("Low-level ERROR: {m}"),
                        };
                        self.out.push_str(&msg);
                        self.out.push('\n');
                        self.done = true;
                        self.in_error = true;
                    }
                }
            }
        }
    }

    fn not_ported(cmd: &[&str]) -> CmdError {
        CmdError::Exec(format!("command not ported yet: {}", cmd.join(" ")))
    }

    fn parse_addr(&self, tok: &str) -> Result<Address, CmdError> {
        // `r0x1000` or `[ram,0x1000]`: a shortcut character, then the offset.
        let t = tok.trim();
        if let Some(inner) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            let mut f = inner.split(',');
            let sp = f.next().unwrap_or("");
            let off = f.next().unwrap_or("");
            let space = self
                .glb
                .space_by_name(sp)
                .ok_or_else(|| CmdError::Parse(format!("Bad address: {tok}")))?;
            let o = crate::arch::read_int(off)
                .ok_or_else(|| CmdError::Parse(format!("Bad address: {tok}")))?;
            return Ok(Address::new(space, o));
        }
        // parse_machaddr: a leading '0' is the default code space,
        // otherwise a space's shortcut character comes first.
        let mut ch = t.chars();
        let c = ch
            .next()
            .ok_or_else(|| CmdError::Parse("Missing address".into()))?;
        let (space, rest) = if c == '0' {
            (Some(self.glb.spaces.default_code), t)
        } else {
            (self.glb.spaces.by_shortcut(c), ch.as_str())
        };
        let space = space.ok_or_else(|| CmdError::Parse(format!("Bad address: {tok}")))?;
        let o = crate::arch::read_int(rest)
            .ok_or_else(|| CmdError::Parse(format!("Bad address: {tok}")))?;
        Ok(Address::new(space, o))
    }

    /// An address with an optional size, `[space,offset,size]`.
    fn parse_addr_size(&self, tok: &str) -> Result<(Address, i32), CmdError> {
        let t = tok.trim();
        if let Some(inner) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            let parts: Vec<&str> = inner.split(',').collect();
            if parts.len() == 3 {
                let a = self.parse_addr(&format!("[{},{}]", parts[0], parts[1]))?;
                let sz = crate::arch::read_int(parts[2])
                    .ok_or_else(|| CmdError::Parse(format!("Bad address: {tok}")))?;
                return Ok((a, sz as i32));
            }
        }
        Ok((self.parse_addr(t)?, -1))
    }

    /// Put the current function back with the others.
    /// Change the prototype of the function at `addr`, wherever its
    /// `Funcdata` lives (making it if need be, as `getFunction` does).
    fn with_function_proto(
        &mut self,
        addr: Address,
        name: &str,
        f: impl FnOnce(&Architecture, &mut crate::fspec::FuncProto) -> Result<(), String>,
    ) -> Result<(), String> {
        let glb = self.glb.clone();
        let fd = if self.fd.as_ref().is_some_and(|fd| fd.baseaddr == addr) {
            self.fd.as_mut().unwrap()
        } else {
            let k = match self.functions.iter().position(|g| g.baseaddr == addr) {
                Some(k) => k,
                None => {
                    self.functions.push(Funcdata::new(glb.clone(), name, addr));
                    self.functions.len() - 1
                }
            };
            &mut self.functions[k]
        };
        let res = f(&glb, &mut fd.funcp);
        glb.symbols
            .borrow_mut()
            .funcprotos
            .insert(addr, fd.funcp.clone());
        res
    }

    fn stash_current(&mut self) {
        if let Some(f) = self.fd.take() {
            self.glb
                .symbols
                .borrow_mut()
                .funcprotos
                .insert(f.baseaddr, f.funcp.clone());
            self.functions.retain(|g| g.baseaddr != f.baseaddr);
            self.functions.push(f);
        }
    }

    fn select_function(&mut self, addr: Address, name: &str) {
        self.stash_current();
        let fd = match self.functions.iter().position(|f| f.baseaddr == addr) {
            Some(k) => self.functions.remove(k),
            None => Funcdata::new(self.glb.clone(), name, addr),
        };
        self.fd = Some(fd);
    }

    /// A function symbol by (possibly namespaced) name, as `IfcFuncload`
    /// finds it: its entry and name.
    fn function_named(&self, funcname: &str) -> Result<(Address, String), CmdError> {
        let db = self.glb.symboltab.borrow();
        let Some((scope, base)) = db.resolve_scope_from_symbol_name(funcname, "::", None) else {
            return Err(CmdError::Exec(format!("Bad namespace: {funcname}")));
        };
        let sym = db
            .query_function_by_name(scope, &base)
            .ok_or_else(|| CmdError::Exec(format!("Unknown function name: {funcname}")))?;
        let e = db
            .first_whole_map(sym)
            .ok_or_else(|| CmdError::Exec(format!("No mapping for symbol: {funcname}")))?;
        Ok((db.entry(e).addr, db.sym(sym).name.clone()))
    }

    fn execute(&mut self, cmd: &[&str], args: &str) -> Result<(), CmdError> {
        let a: Vec<&str> = args.split_whitespace().collect();
        match cmd {
            ["quit"] => {
                self.done = true;
                Ok(())
            }
            ["//"] | ["#"] | ["%"] => Ok(()),
            ["load", "function"] => {
                let name = a.first().copied().unwrap_or("");
                let (addr, nm) = self.function_named(name)?;
                self.select_function(addr, &nm);
                self.follow_flow_current();
                Ok(())
            }
            ["map", "function"] => {
                let addr = self.parse_addr(a.first().copied().unwrap_or(""))?;
                let name = a.get(1).copied().unwrap_or("").to_string();
                // As IfcMapfunction: the symbol takes the full name.
                // "nocode" marks a function with no body; nothing here
                // follows a function's flow before it is decompiled.
                {
                    let glb = self.glb.clone();
                    let mut db = glb.symboltab.borrow_mut();
                    let (scope, _) = db
                        .find_create_scope_from_symbol_name(&name, "::", None)
                        .map_err(CmdError::Lowlevel)?;
                    db.add_function(&glb, scope, addr, &name)
                        .map_err(CmdError::Lowlevel)?;
                }
                self.select_function(addr, &name);
                Ok(())
            }
            ["decompile"] => {
                let Some(fd) = self.fd.as_mut() else {
                    return Err(CmdError::Exec("No function selected".into()));
                };
                if fd.flags & crate::funcdata::ff::PROCESSING_STARTED != 0 {
                    self.out.push_str("Clearing old decompilation\n");
                    fd.clear_for_restart();
                }
                self.out.push_str(&format!("Decompiling {}\n", fd.name));
                let mut root = root_action(&self.current).ok_or_else(|| {
                    CmdError::Exec(format!("unknown action group {}", self.current))
                })?;
                if let Some(n) = &self.stop_after {
                    match n.split_once('@') {
                        Some((name, nth)) => {
                            root.stop_after_nth(name, nth.parse().unwrap_or(1));
                        }
                        None => root.truncate_after(n),
                    }
                }
                root.reset(fd);
                let res = root.perform(fd)?;
                self.out.push_str("Decompilation complete");
                if res == 0 {
                    self.out.push_str(" (no change)");
                }
                self.out.push('\n');
                Ok(())
            }
            ["print", "raw"] => {
                let Some(fd) = self.fd.as_ref() else {
                    return Err(CmdError::Exec("No function selected".into()));
                };
                let s = fd.print_raw()?;
                self.bulk.push_str(&s);
                Ok(())
            }
            ["option", ..] => {
                let name = a.first().copied().unwrap_or("");
                let val = a.get(1).copied().unwrap_or("");
                match name {
                    "readonly" => {
                        self.glb.options.borrow_mut().readonlypropagate = val == "on";
                        Ok(())
                    }
                    "noreturn" => {
                        // OptionNoReturn: the function stops flow at calls.
                        let addr = match self.function_named(val) {
                            Ok((a, _)) => a,
                            Err(_) => {
                                return Err(CmdError::Lowlevel(format!(
                                    "Unknown function name: {val}"
                                )))
                            }
                        };
                        let on = a.get(2).map_or(true, |v| *v != "off");
                        self.with_function_proto(addr, val, |_, p| {
                            p.set_no_return(on);
                            Ok(())
                        })
                        .map_err(CmdError::Lowlevel)
                    }
                    "integerformat" => {
                        // How C output shows integers; printing comes later.
                        match val {
                            "hex" | "dec" | "best" => Ok(()),
                            _ => Err(CmdError::Lowlevel(format!(
                                "Unknown integer format option: {val}"
                            ))),
                        }
                    }
                    _ => Err(CmdError::Exec(format!("option not ported yet: {name}"))),
                }
            }
            ["override", "flow"] => {
                let addr = self.parse_addr(a.first().copied().unwrap_or(""))?;
                let kind = match a.get(1).copied().unwrap_or("") {
                    "branch" => ovr::BRANCH,
                    "call" => ovr::CALL,
                    "callreturn" => ovr::CALL_RETURN,
                    "return" => ovr::RETURN,
                    other => {
                        return Err(CmdError::Parse(format!("Bad flow override type: {other}")))
                    }
                };
                let Some(fd) = self.fd.as_mut() else {
                    return Err(CmdError::Exec("No function selected".into()));
                };
                fd.flow_overrides.insert(addr, kind);
                Ok(())
            }
            ["parse", "line"] => {
                // As IfcParseLine and parse_C.
                let decl = {
                    let mut types = self.glb.types.borrow_mut();
                    crate::cparse::parse_c(&mut types, args).map_err(CmdError::Parse)?
                };
                match decl {
                    crate::cparse::Declaration::Prototype(mut pieces) => {
                        // Architecture::setPrototype
                        let (addr, name) = match self.function_named(&pieces.name) {
                            Ok(x) => x,
                            Err(_) => {
                                return Err(CmdError::Parse(format!(
                                    "Unknown function name: {}",
                                    pieces.name
                                )))
                            }
                        };
                        // TypeDeclarator::getPrototype: getModel of an
                        // unnamed model finds none.
                        pieces.model = None;
                        self.with_function_proto(addr, &name, |glb, p| p.set_pieces(glb, &pieces))
                            .map_err(CmdError::Parse)?;
                    }
                    crate::cparse::Declaration::Type(_) => {}
                    crate::cparse::Declaration::Value(..) => {
                        // A plain declaration names nothing for the program.
                    }
                }
                Ok(())
            }
            ["map", "address"] => {
                // As IfcMapaddress: a variable of a type at an address.
                let (atok, rest) = args
                    .trim_start()
                    .split_once(char::is_whitespace)
                    .unwrap_or((args, ""));
                let addr = self.parse_addr(atok)?;
                let (name, ty) = {
                    let mut types = self.glb.types.borrow_mut();
                    crate::cparse::parse_type(&mut types, rest.trim()).map_err(CmdError::Parse)?
                };
                let mut flags = crate::ir::vf::NAMELOCK | crate::ir::vf::TYPELOCK;
                let glb = self.glb.clone();
                let mut db = glb.symboltab.borrow_mut();
                let lw = CmdError::Lowlevel;
                match self.fd.as_ref() {
                    Some(fd) => {
                        let e = db
                            .add_symbol(&glb, fd.localmap, &name, ty, addr, Address::invalid())
                            .map_err(lw)?;
                        let sym = db.entry(e).symbol;
                        db.set_attribute(&glb, sym, flags);
                    }
                    None => {
                        flags |= db.get_property(&addr);
                        let (scope, base) = db
                            .find_create_scope_from_symbol_name(&name, "::", None)
                            .map_err(lw)?;
                        let e = db
                            .add_symbol(&glb, scope, &base, ty, addr, Address::invalid())
                            .map_err(lw)?;
                        let sym = db.entry(e).symbol;
                        db.set_attribute(&glb, sym, flags);
                        if db.scope(scope).parent.is_some() {
                            let e = db.first_whole_map(sym).unwrap();
                            let (sp, f, l) = {
                                let en = db.entry(e);
                                (en.addr.space, en.first(), en.last())
                            };
                            db.add_range(scope, sp, f, l);
                        }
                    }
                }
                Ok(())
            }
            ["pointer", "setting"] => {
                // As IfcPointerSetting.
                if a.len() < 3 {
                    return Err(CmdError::Parse("Missing setting".into()));
                }
                let (type_name, base_type, setting) = (a[0], a[1], a[2]);
                let mut types = self.glb.types.borrow_mut();
                match setting {
                    "offset" => {
                        let off =
                            a.get(3).and_then(|v| crate::arch::read_int(v)).unwrap_or(0) as i64;
                        if off <= 0 {
                            return Err(CmdError::Parse("Missing offset".into()));
                        }
                        let bt = types
                            .find_by_name(base_type)
                            .filter(|t| types.get(*t).meta == crate::types::Meta::Struct)
                            .ok_or_else(|| {
                                CmdError::Parse("Base-type must be a structure".into())
                            })?;
                        let ptrto = types.ptr_to_from_parent(bt, off as i32);
                        let sp = self.glb.spaces.get(self.glb.spaces.default_data);
                        let (sz, ws) = (sp.addr_size as i32, sp.word_size);
                        types.get_pointer_rel(sz, bt, ptrto, ws, off as i32, type_name);
                    }
                    other => {
                        return Err(CmdError::Parse(format!("Unknown pointer setting: {other}")))
                    }
                }
                self.out
                    .push_str(&format!("Successfully created pointer: {type_name}\n"));
                Ok(())
            }
            ["set", "track"] => {
                // As IfcSettrackedrange.
                let name = a.first().copied().unwrap_or("");
                if name.is_empty() {
                    return Err(CmdError::Parse("Missing tracked register name".into()));
                }
                let val = a
                    .get(1)
                    .and_then(|v| crate::arch::read_int(v))
                    .ok_or_else(|| CmdError::Parse("Missing context value".into()))?;
                let loc = self
                    .glb
                    .register(name)
                    .ok_or_else(|| CmdError::Lowlevel(format!("Unknown register: {name}")))?;
                let mut tracked = self.glb.tracked.borrow_mut();
                if a.len() < 3 {
                    tracked.push(crate::arch::Tracked {
                        loc,
                        val,
                        range: None,
                    });
                    return Ok(());
                }
                let a1 = self.parse_addr(a[2])?;
                let a2 = self.parse_addr(a.get(3).copied().unwrap_or(""))?;
                if a2 <= a1 {
                    return Err(CmdError::Parse("Bad address range".into()));
                }
                let r = Some((a1, a2));
                let defaults: Vec<crate::arch::Tracked> = tracked
                    .iter()
                    .filter(|t| t.range.is_none())
                    .cloned()
                    .collect();
                tracked.retain(|t| t.range != r);
                for mut d in defaults {
                    d.range = r;
                    tracked.push(d);
                }
                tracked.push(crate::arch::Tracked { loc, val, range: r });
                Ok(())
            }
            ["volatile"] => {
                // As IfcVolatile: `[space,offset,size]`.
                let tok = a.first().copied().unwrap_or("");
                let inner = tok.trim_start_matches('[').trim_end_matches(']');
                let parts: Vec<&str> = inner.split(',').collect();
                let size = parts
                    .get(2)
                    .and_then(|v| crate::arch::read_int(v))
                    .unwrap_or(0);
                if size == 0 {
                    return Err(CmdError::Exec("Must specify a size".into()));
                }
                let addr =
                    self.parse_addr(&format!("[{},{}]", parts[0], parts.get(1).unwrap_or(&"")))?;
                let range = Range {
                    space: addr.space,
                    first: addr.offset,
                    last: addr.offset + size - 1,
                };
                self.glb.symboltab.borrow_mut().set_property_range(
                    &self.glb.spaces,
                    crate::ir::vf::VOLATIL,
                    &range,
                    true,
                );
                self.out.push_str("Successfully marked range as volatile\n");
                Ok(())
            }
            // These record what later actions read (dynamic symbols,
            // equates, prototype pieces, display formats); none of those
            // actions is ported yet, and nothing before them reads it.
            ["map", "hash"]
            | ["map", "unionfacet"]
            | ["map", "convert"]
            | ["map", "param"]
            | ["map", "return"] => {
                if self.fd.is_none() {
                    return Err(CmdError::Exec("No function loaded".into()));
                }
                let hexv = |t: &str| u64::from_str_radix(t.trim_start_matches("0x"), 16).ok();
                match cmd {
                    ["map", "hash"] => {
                        // addr hash type-and-name
                        let mut it = args.split_whitespace();
                        let addr = self.parse_addr(it.next().unwrap_or(""))?;
                        let hash = it
                            .next()
                            .and_then(hexv)
                            .ok_or_else(|| CmdError::Parse("Missing hash".into()))?;
                        let rest: Vec<&str> = it.collect();
                        let (name, ty) = {
                            let mut types = self.glb.types.borrow_mut();
                            crate::cparse::parse_type(&mut types, &rest.join(" "))
                                .map_err(CmdError::Parse)?
                        };
                        self.fd
                            .as_mut()
                            .unwrap()
                            .dynamic_symbols
                            .push((addr, hash, ty, name, None));
                    }
                    ["map", "unionfacet"] => {
                        // union field addr hash
                        let uname = a.first().copied().unwrap_or("");
                        let ty = self
                            .glb
                            .types
                            .borrow()
                            .find_by_name(uname)
                            .filter(|t| {
                                self.glb.types.borrow().get(*t).meta == crate::types::Meta::Union
                            })
                            .ok_or_else(|| {
                                CmdError::Parse(format!("Bad union data-type: {uname}"))
                            })?;
                        let field: i32 = a
                            .get(1)
                            .and_then(|v| v.parse().ok())
                            .ok_or_else(|| CmdError::Parse("Bad field index".into()))?;
                        let addr = self.parse_addr(a.get(2).copied().unwrap_or(""))?;
                        let hash = a
                            .get(3)
                            .and_then(|v| hexv(v))
                            .ok_or_else(|| CmdError::Parse("Missing hash".into()))?;
                        let name = format!("unionfacet{field}_{hash:x}");
                        self.fd.as_mut().unwrap().dynamic_symbols.push((
                            addr,
                            hash,
                            ty,
                            name,
                            Some(field),
                        ));
                    }
                    ["map", "convert"] => {
                        let fmt = a.first().copied().unwrap_or("");
                        if !matches!(fmt, "hex" | "dec" | "oct" | "bin" | "char") {
                            return Err(CmdError::Parse("Bad convert format".into()));
                        }
                        let value = a
                            .get(1)
                            .and_then(|v| hexv(v))
                            .ok_or_else(|| CmdError::Parse("Bad value".into()))?;
                        let addr = self.parse_addr(a.get(2).copied().unwrap_or(""))?;
                        let hash = a
                            .get(3)
                            .and_then(|v| hexv(v))
                            .ok_or_else(|| CmdError::Parse("Missing hash".into()))?;
                        self.fd.as_mut().unwrap().equates.push((
                            fmt.to_string(),
                            value,
                            addr,
                            hash,
                        ));
                    }
                    _ => {
                        // map param N addr type-and-name / map return addr type
                        let is_param = cmd[1] == "param";
                        let mut it = args.split_whitespace();
                        let slot: i32 = if is_param {
                            it.next().and_then(|v| v.parse().ok()).ok_or_else(|| {
                                CmdError::Parse("Missing parameter position".into())
                            })?
                        } else {
                            -1
                        };
                        let atok = it.next().unwrap_or("");
                        let (addr, size) = self.parse_addr_size(atok)?;
                        let rest: Vec<&str> = it.collect();
                        let (name, ty) = {
                            let mut types = self.glb.types.borrow_mut();
                            crate::cparse::parse_type(&mut types, &rest.join(" "))
                                .map_err(CmdError::Parse)?
                        };
                        self.fd
                            .as_mut()
                            .unwrap()
                            .proto_pieces
                            .push((slot, addr, size, ty, name));
                    }
                }
                Ok(())
            }
            ["force", "datatype"] => {
                let tname = a.first().copied().unwrap_or("");
                let ty = self
                    .glb
                    .types
                    .borrow()
                    .find_by_name(tname)
                    .ok_or_else(|| CmdError::Exec(format!("Unknown data-type: {tname}")))?;
                let fmt = a.get(1).copied().unwrap_or("");
                if !matches!(fmt, "hex" | "dec" | "oct" | "bin" | "char") {
                    return Err(CmdError::Exec(format!("Unknown format: {fmt}")));
                }
                self.glb
                    .symbols
                    .borrow_mut()
                    .type_formats
                    .insert(ty, fmt.to_string());
                self.out.push_str("Successfully forced data-type display\n");
                Ok(())
            }
            ["map", "label"] => {
                let name = a.first().copied().unwrap_or("").to_string();
                let addr = self.parse_addr(a.get(1).copied().unwrap_or(""))?;
                // As IfcMaplabel.
                let glb = self.glb.clone();
                let mut db = glb.symboltab.borrow_mut();
                let scope = match self.fd.as_ref() {
                    Some(fd) => fd.localmap,
                    None => db.global_scope(),
                };
                let sym = db
                    .add_code_label(&glb, scope, addr, &name)
                    .map_err(CmdError::Lowlevel)?;
                db.set_attribute(&glb, sym, crate::ir::vf::NAMELOCK | crate::ir::vf::TYPELOCK);
                Ok(())
            }
            ["comment", "instruction"] => {
                let Some(fd) = self.fd.as_ref() else {
                    return Err(CmdError::Exec("No function selected".into()));
                };
                let (atok, rest) = args
                    .trim_start()
                    .split_once(char::is_whitespace)
                    .unwrap_or((args, ""));
                let addr = self.parse_addr(atok)?;
                let f = fd.baseaddr;
                self.glb.symbols.borrow_mut().comments.push((
                    f,
                    addr,
                    rest.trim_start().to_string(),
                ));
                Ok(())
            }
            ["set", "context"] => {
                // Context only changes how bytes decode; the p-code this
                // port reads already reflects it.
                Ok(())
            }
            _ => Err(Self::not_ported(cmd)),
        }
    }

    /// As `IfaceDecompData::followFlow`.
    fn follow_flow_current(&mut self) {
        let fd = self.fd.as_mut().unwrap();
        match fd.follow_flow() {
            Ok(_) => {
                let mut s = format!("Function {}: ", fd.name);
                fd.glb.print_raw_addr(&mut s, &fd.baseaddr);
                self.out.push_str(&s);
                self.out.push('\n');
            }
            Err(e) => {
                self.out
                    .push_str(&format!("Function {}: {}\n", fd.name, e.0));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_abbreviate_as_ghidras_console() {
        let m = |l: &str| match_command(l).unwrap().unwrap();
        assert_eq!(
            m("lo fu testval"),
            (vec!["load", "function"], "testval".to_string())
        );
        assert_eq!(m("dec").0, vec!["decompile"]);
        assert_eq!(m("print C").0, vec!["print", "C"]);
        assert_eq!(m("print raw").0, vec!["print", "raw"]);
        assert_eq!(m("map fun r0x1000 f").0, vec!["map", "function"]);
        assert_eq!(m("quit").0, vec!["quit"]);
        assert!(match_command("zzz").is_err());
    }
}
