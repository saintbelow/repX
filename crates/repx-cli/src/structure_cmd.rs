//! `repx structure <file> [PATH]`: every header and table of a file.

use crate::{design, Args};
use repx_core::structure::{self, Node};
use std::process::ExitCode;

/// Print the tree, or the part of it at a `/`-separated PATH of names.
pub fn run_structure(bytes: &[u8], args: &Args) -> ExitCode {
    let root = structure::of(bytes);
    let node = match args.at(2) {
        Some(path) => match root.get(path) {
            Some(n) => n,
            None => {
                eprintln!(
                    "{} there is no {path:?} in this file's structure; the top level has: {}",
                    design::paint_err("err", "error:"),
                    root.children
                        .iter()
                        .map(|c| c.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                return ExitCode::FAILURE;
            }
        },
        None => &root,
    };
    if let Some(dir) = &args.out {
        return write_pictures(node, dir);
    }
    if args.json {
        println!("{}", node.to_json().to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    let depth = args.depth.unwrap_or(usize::MAX);
    print(node, 0, depth);
    ExitCode::SUCCESS
}

fn print(n: &Node, level: usize, depth: usize) {
    let pad = "  ".repeat(level);
    let mut line = format!("{pad}{}", n.name);
    if !n.value.is_empty() {
        line.push_str("  ");
        line.push_str(&if n.warn {
            design::paint("err", &n.value)
        } else {
            n.value.clone()
        });
    }
    if let Some(o) = n.off {
        let place = match n.size {
            Some(s) => format!("  @0x{o:x}+0x{s:x}"),
            None => format!("  @0x{o:x}"),
        };
        line.push_str(&design::paint("muted", &place));
    }
    println!("{line}");
    if let Some(t) = &n.text {
        for l in t.lines() {
            println!("{pad}  {} {l}", design::paint("muted", "│"));
        }
    }
    if let Some(p) = &n.png {
        println!(
            "{pad}  {} PNG, {} bytes (write it with --out DIR)",
            design::paint("muted", "│"),
            p.len()
        );
    }
    if level >= depth {
        if !n.children.is_empty() {
            println!(
                "{pad}  {}",
                design::paint("muted", &format!("… {} more", n.children.len()))
            );
        }
        return;
    }
    for c in &n.children {
        print(c, level + 1, depth);
    }
}

/// `--out DIR`: every picture in the tree as a PNG file.
fn write_pictures(n: &Node, dir: &str) -> ExitCode {
    let mut found = Vec::new();
    collect(n, "", &mut found);
    if found.is_empty() {
        eprintln!(
            "{} there are no pictures here",
            design::paint_err("err", "error:")
        );
        return ExitCode::FAILURE;
    }
    if let Err(e) = std::fs::create_dir_all(dir) {
        eprintln!(
            "{} cannot make {dir}: {e}",
            design::paint_err("err", "error:")
        );
        return ExitCode::FAILURE;
    }
    for (i, (name, png)) in found.iter().enumerate() {
        let file = std::path::Path::new(dir).join(format!("{i:03}-{name}.png"));
        let made = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
            .and_then(|mut f| std::io::Write::write_all(&mut f, png));
        match made {
            Ok(()) => println!("{}: {} bytes", file.display(), png.len()),
            Err(e) => {
                eprintln!(
                    "{} {}: {e}",
                    design::paint_err("err", "error:"),
                    file.display()
                );
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

fn collect<'a>(n: &'a Node, path: &str, out: &mut Vec<(String, &'a [u8])>) {
    let here: String = format!("{path}{}", n.name)
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if let Some(p) = &n.png {
        out.push((
            here.chars()
                .rev()
                .take(48)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect(),
            p,
        ));
    }
    for c in &n.children {
        collect(c, &format!("{here}-"), out);
    }
}
