//! Built-in type libraries: the real prototypes of the C library, POSIX and
//! Win32, as their headers declare them, given to a program's calls by name.
//!
//! IDA keeps these as `.til` files and Ghidra as data type archives; repX
//! keeps them as C, under `types/lib/`, read by the same parser as the
//! analyst's own declarations. A library declares nothing until a program
//! calls one of its functions; then its types and the prototypes of just
//! those functions are added, so `connect(fd, addr, 16)` reads its second
//! argument as a `const struct sockaddr *`.

use super::{Target, Type, Types};
use crate::format::Format;
use std::collections::BTreeSet;
use std::sync::Mutex;

/// One library: its id, what to call it, and its header.
pub struct Library {
    pub id: &'static str,
    pub name: &'static str,
    pub about: &'static str,
    /// Libraries whose types this one's use.
    pub needs: &'static [&'static str],
    c: &'static str,
}

pub const LIBRARIES: [Library; 3] = [
    Library {
        id: "libc",
        name: "C library",
        about: "C11: stdio, stdlib, string, ctype, wchar, math, time, signal and locale",
        needs: &[],
        c: include_str!("lib/libc.h"),
    },
    Library {
        id: "posix",
        name: "POSIX",
        about:
            "unistd, fcntl, sys/stat, mman, wait, sockets, netdb, poll, dirent, pthread and dlfcn",
        needs: &["libc"],
        c: include_str!("lib/posix.h"),
    },
    Library {
        id: "win32",
        name: "Win32",
        about: "kernel32, user32, advapi32, ws2_32, wininet, shell32 and ntdll",
        needs: &[],
        c: include_str!("lib/win32.h"),
    },
];

const MARKER: &str = "/* ---- functions ---- */";

/// Parsed libraries, by library and target: parsing is quick, but a
/// project applies its types again after every edit of them.
static PARSED: Mutex<Vec<(&'static str, &'static str, Types)>> = Mutex::new(Vec::new());

pub fn library(id: &str) -> Option<&'static Library> {
    LIBRARIES.iter().find(|l| l.id == id)
}

impl Library {
    /// Its types, then its prototypes.
    fn parts(&self) -> (&'static str, &'static str) {
        self.c.split_once(MARKER).unwrap_or((self.c, ""))
    }

    /// The library read for a target, with the types of those it needs.
    pub fn parsed(&self, target: Target) -> Types {
        if let Ok(cache) = PARSED.lock() {
            if let Some((_, _, t)) = cache
                .iter()
                .find(|(l, n, _)| *l == self.id && *n == target.name)
            {
                return t.clone();
            }
        }
        let mut t = Types::new(target);
        for n in self.needs.iter().filter_map(|n| library(n)) {
            t.declare(n.parts().0);
        }
        t.declare(self.c);
        if let Ok(mut cache) = PARSED.lock() {
            cache.push((self.id, target.name, t.clone()));
        }
        t
    }

    /// The functions it gives prototypes to.
    pub fn functions(&self, target: Target) -> Vec<String> {
        let t = self.parsed(target);
        t.names()
            .into_iter()
            .filter(|(k, n)| *k == "function" && t.function(n).is_some())
            .map(|(_, n)| n)
            .collect()
    }
}

/// The libraries a program of this format calls into, unless the analyst
/// chooses others.
pub fn automatic(format: Format) -> Vec<&'static str> {
    match format {
        Format::Pe | Format::Coff => vec!["libc", "win32"],
        Format::Elf | Format::MachO | Format::MachOFat => vec!["libc", "posix"],
        _ => vec!["libc"],
    }
}

/// A called name as headers spell it: no symbol version, and no leading
/// underscore that only Mach-O and 32-bit Windows add.
pub fn plain(name: &str) -> &str {
    let name = name.split('@').next().unwrap_or(name);
    name.strip_prefix("__imp_").unwrap_or(name)
}

/// What [`apply`] added.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Applied {
    /// Functions given a prototype, with the library each came from.
    pub functions: Vec<(String, &'static str)>,
    /// Every name the libraries declared, types included.
    pub names: BTreeSet<String>,
}

/// Declare into `lib` the prototypes the chosen libraries give to the
/// `called` names, and the types those prototypes use. Names `lib` already
/// declares keep their declaration.
pub fn apply(lib: &mut Types, ids: &[&str], called: &BTreeSet<String>) -> Applied {
    let mut order: Vec<&'static Library> = Vec::new();
    for id in ids {
        let Some(l) = library(id) else { continue };
        for n in l.needs.iter().filter_map(|n| library(n)).chain([l]) {
            if !order.iter().any(|o| o.id == n.id) {
                order.push(n);
            }
        }
    }
    let mut out = Applied::default();
    let mut protos = String::new();
    let mut wanted: Vec<&'static Library> = Vec::new();
    for l in &order {
        if !ids.contains(&l.id) {
            continue;
        }
        let parsed = l.parsed(lib.target);
        for name in called {
            let bare = plain(name);
            let found = [bare, bare.strip_prefix('_').unwrap_or(bare)]
                .into_iter()
                .find_map(|n| Some((n, parsed.function(n)?)));
            let Some((n, p)) = found else { continue };
            if lib.function(n).is_some() || out.functions.iter().any(|f| f.0 == n) {
                continue;
            }
            let ty = Type::Func(Box::new(p.clone()));
            protos.push_str(&parsed.declarator(&ty, n));
            protos.push_str(";\n");
            out.functions.push((n.to_string(), l.id));
            for need in l.needs.iter().filter_map(|n| library(n)).chain([*l]) {
                if !wanted.iter().any(|w| w.id == need.id) {
                    wanted.push(need);
                }
            }
        }
    }
    if out.functions.is_empty() {
        return out;
    }
    let before: BTreeSet<String> = lib.names().into_iter().map(|(_, n)| n).collect();
    let mut c = String::new();
    for l in order.iter().filter(|o| wanted.iter().any(|w| w.id == o.id)) {
        c.push_str(l.parts().0);
        c.push('\n');
    }
    c.push_str(&protos);
    lib.declare(&c);
    out.names = lib
        .names()
        .into_iter()
        .map(|(_, n)| n)
        .filter(|n| !before.contains(n))
        .collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::Arch;

    #[test]
    fn type_libraries_parse_whole() {
        for target in [
            Target::of(Arch::X86_64, Format::Elf),
            Target::of(Arch::AArch64, Format::MachO),
            Target::of(Arch::X86_64, Format::Pe),
            Target::of(Arch::X86, Format::Pe),
        ] {
            for l in &LIBRARIES {
                let mut t = Types::new(target);
                for n in l.needs.iter().filter_map(|n| library(n)) {
                    assert!(t.declare(n.parts().0).problems.is_empty());
                }
                let d = t.declare(l.c);
                assert!(
                    d.problems.is_empty(),
                    "{} on {}: {:?}",
                    l.id,
                    target.name,
                    d.problems
                );
                let count = l.functions(target).len();
                assert!(count > 150, "{} declares {count} functions", l.id);
            }
        }
    }

    #[test]
    fn type_libraries_give_win32_prototypes() {
        let target = Target::of(Arch::X86_64, Format::Pe);
        let mut lib = Types::new(target);
        let called: BTreeSet<String> = [
            "CreateFileW",
            "VirtualAlloc",
            "__imp_GetProcAddress",
            "printf",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let a = apply(&mut lib, &automatic(Format::Pe), &called);
        let mut names: Vec<(&str, &str)> =
            a.functions.iter().map(|f| (f.0.as_str(), f.1)).collect();
        names.sort();
        assert_eq!(
            names,
            [
                ("CreateFileW", "win32"),
                ("GetProcAddress", "win32"),
                ("VirtualAlloc", "win32"),
                ("printf", "libc")
            ]
        );
        let f = lib.function("CreateFileW").unwrap();
        assert_eq!(f.params.len(), 7);
        assert_eq!(lib.name(&f.params[3].ty), "LPSECURITY_ATTRIBUTES");
        assert_eq!(lib.size_of(&f.params[3].ty), Some(8));
        assert_eq!(
            lib.name(&lib.function("VirtualAlloc").unwrap().ret),
            "LPVOID"
        );
    }

    #[test]
    fn type_libraries_declare_only_what_is_called() {
        let target = Target::of(Arch::X86_64, Format::Elf);
        let mut lib = Types::new(target);
        lib.declare("int strlen(const char *s, int mine);");
        let called: BTreeSet<String> = [
            "connect@GLIBC_2.2.5",
            "_malloc",
            "strlen",
            "not_a_libc_call",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let a = apply(&mut lib, &["libc", "posix"], &called);
        let names: Vec<&str> = a.functions.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(names, ["malloc", "connect"]);
        // The analyst's own declaration wins.
        assert_eq!(lib.function("strlen").unwrap().params.len(), 2);
        let c = lib.function("connect").unwrap();
        assert_eq!(lib.name(&c.params[1].ty), "struct sockaddr *");
        assert!(lib.function("socket").is_none(), "only what is called");
        assert!(a.names.contains("connect") && a.names.contains("sockaddr"));
        // Nothing called, nothing declared.
        let mut empty = Types::new(target);
        let unix: BTreeSet<String> = ["pthread_create".to_string()].into();
        assert!(apply(&mut empty, &["win32"], &unix).functions.is_empty());
        assert!(empty.is_empty());
    }
}
