// Panic locations for repX's tests (tools/make_panic_fixtures.sh): each
// marked line can panic, so the build keeps a core::panic::Location with
// this file, the line and the column.
#![no_std]
use core::panic::PanicInfo;

#[no_mangle]
pub extern "C" fn pick(v: *const u32, n: usize, i: usize) -> u32 {
    let s = unsafe { core::slice::from_raw_parts(v, n) };
    s[i] // panic: pick
}

#[no_mangle]
pub extern "C" fn ratio(a: u32, b: u32) -> u32 {
    a / b // panic: ratio
}

#[no_mangle]
pub extern "C" fn first(v: *const u32, n: usize) -> u32 {
    let s = unsafe { core::slice::from_raw_parts(v, n) };
    *s.first().unwrap() // panic: first
}

#[no_mangle]
pub extern "C" fn limited(x: u32) -> u32 {
    if x > 100 {
        panic!("too big") // panic: limited
    }
    x * 3
}

#[no_mangle]
pub extern "C" fn window(v: *const u8, n: usize, at: usize) -> u32 {
    let s = unsafe { core::slice::from_raw_parts(v, n) };
    let w = &s[at..at + 4]; // panic: window
    u32::from_le_bytes([w[0], w[1], w[2], w[3]])
}

#[panic_handler]
fn on_panic(_: &PanicInfo) -> ! {
    loop {}
}
