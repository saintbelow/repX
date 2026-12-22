//! Breakpoints as records, the way x64dbg keeps them.
//!
//! A code breakpoint is at a file address (the listing's); a data
//! breakpoint watches runtime memory. Each counts its hits and may carry a
//! condition, log text and a command. A data breakpoint over more than one
//! machine word takes several of the CPU's watch registers, so how many
//! ranges fit is the CPU's limit, reported as such.

use repx_core::Json;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A trap instruction written into the code.
    Software,
    /// A debug register: nothing in memory changes.
    Hardware,
    /// Stop when memory is written.
    Write,
    /// Stop when memory is read (and only then).
    Read,
    /// Stop when memory is read or written.
    Access,
    /// Stop when a library whose path contains `name` is loaded.
    Library,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Software => "software",
            Kind::Hardware => "hardware",
            Kind::Write => "write",
            Kind::Read => "read",
            Kind::Access => "access",
            Kind::Library => "library",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "software" | "bp" | "" => Kind::Software,
            "hardware" | "execute" | "x" => Kind::Hardware,
            "write" | "w" => Kind::Write,
            "read" | "r" => Kind::Read,
            "access" | "a" | "rw" => Kind::Access,
            "library" | "dll" => Kind::Library,
            _ => return None,
        })
    }

    /// Watches memory rather than code.
    pub fn data(self) -> bool {
        matches!(self, Kind::Write | Kind::Read | Kind::Access)
    }

    /// Stops when code at its address is about to run.
    pub fn code(self) -> bool {
        matches!(self, Kind::Software | Kind::Hardware)
    }

    /// The `Z` packet type.
    pub fn packet(self) -> u8 {
        match self {
            Kind::Software => 0,
            Kind::Hardware => 1,
            Kind::Write => 2,
            Kind::Read => 3,
            Kind::Access | Kind::Library => 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Point {
    pub kind: Kind,
    /// File address for code; runtime address for data.
    pub at: u64,
    /// Bytes watched, for data.
    pub size: u64,
    pub enabled: bool,
    /// Pause only when this is true; empty is always.
    pub condition: String,
    /// Written to the log on every hit, with `{expr}` filled in.
    pub log: String,
    /// Debugger commands run when it pauses, separated by `;`.
    pub command: String,
    pub hits: u64,
    /// Pause only from this hit on; 0 and 1 both mean the first.
    pub after: u64,
    /// Removed once it has paused.
    pub once: bool,
    /// A name for it: the symbol it was set on, or a library to wait for.
    pub name: String,
}

impl Point {
    pub fn new(kind: Kind, at: u64, size: u64) -> Point {
        Point {
            kind,
            at,
            size: if kind.data() { size.max(1) } else { 0 },
            enabled: true,
            condition: String::new(),
            log: String::new(),
            command: String::new(),
            hits: 0,
            after: 0,
            once: false,
            name: String::new(),
        }
    }

    /// Whether `addr` (runtime, for data) falls in what this watches.
    pub fn covers(&self, addr: u64, len: u64) -> bool {
        addr < self.at.saturating_add(self.size) && self.at < addr.saturating_add(len.max(1))
    }

    pub fn same(&self, kind: Kind, at: u64) -> bool {
        self.at == at && self.kind == kind
    }

    pub fn to_json(&self) -> Json {
        let s = |v: &str| Json::str(v.to_string());
        Json::Object(
            [
                ("kind", s(self.kind.name())),
                ("addr", Json::str(format!("0x{:x}", self.at))),
                ("size", Json::U64(self.size)),
                ("enabled", Json::Bool(self.enabled)),
                ("condition", s(&self.condition)),
                ("log", s(&self.log)),
                ("command", s(&self.command)),
                ("hits", Json::U64(self.hits)),
                ("after", Json::U64(self.after)),
                ("once", Json::Bool(self.once)),
                ("name", s(&self.name)),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        )
    }

    /// Change the fields a request names; others stay as they are.
    pub fn edit(&mut self, r: &Json) -> Result<(), String> {
        let text = |k: &str| r.get(k).and_then(Json::as_str).map(str::to_string);
        let flag = |k: &str| match r.get(k) {
            Some(Json::Bool(b)) => Some(*b),
            _ => None,
        };
        let count = |k: &str| match r.get(k) {
            Some(Json::U64(n)) => Ok(Some(*n)),
            Some(v) => v
                .as_str()
                .and_then(crate::session::parse_number)
                .map(Some)
                .ok_or_else(|| format!("{k} is not a number")),
            None => Ok(None),
        };
        for (k, field) in [
            ("condition", &mut self.condition),
            ("log", &mut self.log),
            ("command", &mut self.command),
            ("name", &mut self.name),
        ] {
            if let Some(v) = text(k) {
                if v.len() > 4096 {
                    return Err(format!("the {k} is too long"));
                }
                *field = v;
            }
        }
        if let Some(b) = flag("enabled") {
            self.enabled = b;
        }
        if let Some(b) = flag("once") {
            self.once = b;
        }
        if let Some(n) = count("after")? {
            self.after = n;
        }
        if let Some(n) = count("hits")? {
            self.hits = n;
        }
        Ok(())
    }
}

/// Split a watched range into what one watch register can cover: aligned
/// pieces of 1, 2, 4 or 8 bytes.
pub fn pieces(at: u64, size: u64) -> Vec<(u64, u8)> {
    let mut out = Vec::new();
    let (mut a, end) = (at, at.saturating_add(size.max(1)));
    while a < end && out.len() <= 64 {
        let n = [8u64, 4, 2, 1]
            .into_iter()
            .find(|&n| a % n == 0 && a.checked_add(n).is_some_and(|e| e <= end))
            .unwrap_or(1);
        out.push((a, n as u8));
        a = a.saturating_add(n);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_split_into_watch_registers() {
        assert_eq!(pieces(0x1000, 8), vec![(0x1000, 8)]);
        assert_eq!(pieces(0x1003, 1), vec![(0x1003, 1)]);
        assert_eq!(
            pieces(0x1003, 8),
            vec![(0x1003, 1), (0x1004, 4), (0x1008, 2), (0x100a, 1)]
        );
        assert_eq!(pieces(0x1000, 32).len(), 4);
        assert_eq!(pieces(u64::MAX - 1, 8), vec![(u64::MAX - 1, 1)]);
        assert!(pieces(0, 1 << 20).len() <= 65, "bounded");
    }

    #[test]
    fn breakpoints_edit_and_describe_themselves() {
        let mut p = Point::new(Kind::Write, 0x2000, 4);
        assert!(p.covers(0x2003, 1) && !p.covers(0x2004, 8) && p.covers(0x1ffc, 8));
        let r = Json::parse(
            r#"{"condition":"rax == 1","log":"x={rax}","after":"3","once":true,"enabled":false}"#,
        )
        .unwrap();
        p.edit(&r).unwrap();
        assert_eq!(
            (&*p.condition, &*p.log, p.after, p.once, p.enabled),
            ("rax == 1", "x={rax}", 3, true, false)
        );
        let j = p.to_json().to_string();
        assert!(
            j.contains(r#""kind":"write""#) && j.contains(r#""addr":"0x2000""#),
            "{j}"
        );
        assert!(p.edit(&Json::parse(r#"{"after":"x"}"#).unwrap()).is_err());
        assert_eq!(Kind::parse("rw"), Some(Kind::Access));
        assert_eq!(Kind::parse("nope"), None);
        assert_eq!(Point::new(Kind::Software, 1, 9).size, 0);
    }
}
