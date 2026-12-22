//! Time the debugger's basic operations; `tools/debug_bench.py` runs this and
//! LLDB side by side.

use repx_core::{analysis::Analysis, image::Image};
use repx_debug::{Session, Status};
use std::time::Instant;

fn settle(s: &mut Session) {
    while s.status == Status::Running {
        s.poll().expect("poll");
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("program");
    let a = Analysis::run(Image::load(&std::fs::read(&path).expect("read")).expect("image"));
    let at = |n: &str| a.find(n).expect("symbol").addr;
    let us = |t: Instant, n: u32| t.elapsed().as_secs_f64() * 1e6 / n as f64;

    let t = Instant::now();
    let mut s = Session::launch(&a, &path, &[]).expect("launch");
    println!("launch {}", us(t, 1));
    s.toggle_breakpoint(at("tick")).expect("break");
    s.go().expect("go");
    settle(&mut s);
    let t = Instant::now();
    for _ in 0..500 {
        s.go().expect("go");
        settle(&mut s);
        assert_eq!(s.pc(), at("tick"));
    }
    println!("breakpoint {}", us(t, 500));
    s.toggle_breakpoint(at("tick")).expect("clear");
    let t = Instant::now();
    for _ in 0..1000 {
        s.step().expect("step");
        s.registers();
    }
    println!("step {}", us(t, 1000));
    let t = Instant::now();
    for _ in 0..500 {
        s.step().expect("step");
        std::hint::black_box(s.state(&a));
    }
    println!("step+view {}", us(t, 500));
    s.fork().expect("fork");
    let t = Instant::now();
    for _ in 0..1000 {
        s.step().expect("step");
        s.registers();
    }
    println!("emulated-step {}", us(t, 1000));
    let t = Instant::now();
    for _ in 0..1000 {
        s.back().expect("back");
        s.registers();
    }
    println!("step-back {}", us(t, 1000));
}
