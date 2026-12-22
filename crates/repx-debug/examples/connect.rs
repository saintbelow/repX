//! Attach to a debug server, run to a function, and check the fork against it.
//!
//! ```sh
//! qemu-system-aarch64 -M virt -cpu cortex-a57 -display none -kernel K.elf -S -gdb tcp:127.0.0.1:1234
//! cargo run --release -p repx-debug --example connect -- K.elf 127.0.0.1:1234 FUNCTION [STEPS]
//! ```

use repx_core::{analysis::Analysis, image::Image};
use repx_debug::{Session, Status};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let steps = a
        .get(3)
        .map_or(1000, |n| n.parse::<usize>().expect("steps"));
    let an = Analysis::run(Image::load(&std::fs::read(&a[0]).expect("read")).expect("image"));
    let f = an.find(&a[2]).expect("function").addr;
    let mut s = Session::connect(&an, &a[1]).expect("connect");
    s.toggle_breakpoint(f).expect("breakpoint");
    s.go().expect("go");
    while s.status == Status::Running {
        s.poll().expect("poll");
    }
    assert_eq!(s.pc(), f, "{}", s.reason);
    s.toggle_breakpoint(f).expect("clear");
    s.fork().expect("fork");
    let mut path = vec![];
    for _ in 0..steps {
        path.push(s.registers());
        s.step().expect("emulate");
        if s.status != Status::Stopped || s.reason != "stepped" {
            println!("emulator stopped after {}: {}", path.len(), s.reason);
            break;
        }
    }
    s.rejoin().expect("rejoin");
    let t = std::time::Instant::now();
    for (n, want) in path.iter().enumerate() {
        assert_eq!(s.registers(), *want, "after {n} steps");
        s.step().expect("step");
    }
    println!(
        "{} steps agree on every register, {:.0?} each",
        path.len(),
        t.elapsed() / path.len() as u32
    );
}
