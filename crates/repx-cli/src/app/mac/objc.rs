//! Calling AppKit and WebKit through the Objective-C runtime's C functions:
//! sending messages, making classes and blocks, and turning values over.

use std::ffi::{c_char, c_void, CStr, CString};

pub type Id = *mut c_void;
pub type Sel = *const c_void;
pub type Imp = *const c_void;
pub const NIL: Id = std::ptr::null_mut();

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Size {
    pub w: f64,
    pub h: f64,
}
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Rect {
    pub at: Point,
    pub size: Size,
}

/// Who gets a message to `super`, and the class it starts looking in.
#[repr(C)]
pub struct Super {
    pub receiver: Id,
    pub class: Id,
}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    pub fn objc_msgSend();
    pub fn objc_msgSendSuper();
    #[cfg(target_arch = "x86_64")]
    fn objc_msgSend_stret();
    fn objc_allocateClassPair(superclass: Id, name: *const c_char, extra: usize) -> Id;
    fn objc_registerClassPair(class: Id);
    fn class_addMethod(class: Id, name: Sel, imp: Imp, types: *const c_char) -> i8;
    fn objc_getProtocol(name: *const c_char) -> Id;
    fn class_addProtocol(class: Id, protocol: Id) -> i8;
}
extern "C" {
    static _NSConcreteGlobalBlock: c_void;
}
#[link(name = "AppKit", kind = "framework")]
extern "C" {}
#[link(name = "WebKit", kind = "framework")]
extern "C" {}

/// Send a message: `send!(obj, "sel:with:", a; A, b; B => R)`. Each argument
/// is given with its C type, since `objc_msgSend` must be called through a
/// pointer of the method's exact type.
macro_rules! send {
    ($obj:expr, $sel:expr $(, $a:expr ; $t:ty)* => $r:ty) => {{
        #[allow(clippy::missing_transmute_annotations)]
        let f: unsafe extern "C" fn(Id, Sel $(, $t)*) -> $r =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        f($obj, sel($sel) $(, $a)*)
    }};
}

/// The same to `super`: `class` is the one our own class extends.
macro_rules! send_super {
    ($obj:expr, $class:expr, $sel:expr $(, $a:expr ; $t:ty)* => $r:ty) => {{
        #[allow(clippy::missing_transmute_annotations)]
        let f: unsafe extern "C" fn(*const Super, Sel $(, $t)*) -> $r =
            std::mem::transmute(objc_msgSendSuper as unsafe extern "C" fn());
        let to = Super { receiver: $obj, class: class($class) };
        f(&to, sel($sel) $(, $a)*)
    }};
}
pub(crate) use {send, send_super};

pub fn class(name: &str) -> Id {
    let c = CString::new(name).unwrap_or_default();
    unsafe { objc_getClass(c.as_ptr()) }
}

pub fn sel(name: &str) -> Sel {
    let c = CString::new(name).unwrap_or_default();
    unsafe { sel_registerName(c.as_ptr()) }
}

/// An NSString, autoreleased.
pub unsafe fn ns(s: &str) -> Id {
    let c = CString::new(s.replace('\0', "")).unwrap_or_default();
    send!(class("NSString"), "stringWithUTF8String:", c.as_ptr(); *const c_char => Id)
}

pub unsafe fn text(s: Id) -> String {
    if s.is_null() {
        return String::new();
    }
    let p = send!(s, "UTF8String" => *const c_char);
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

pub unsafe fn new(class_name: &str) -> Id {
    send!(send!(class(class_name), "alloc" => Id), "init" => Id)
}

pub unsafe fn is_a(obj: Id, class_name: &str) -> bool {
    !obj.is_null() && send!(obj, "isKindOfClass:", class(class_name); Id => i8) != 0
}

/// Whether `obj` answers a message, for those newer than macOS 11.
pub unsafe fn answers(obj: Id, name: &str) -> bool {
    !obj.is_null() && send!(obj, "respondsToSelector:", sel(name); Sel => i8) != 0
}

/// An NSArray's items.
pub unsafe fn items(array: Id) -> Vec<Id> {
    if array.is_null() {
        return Vec::new();
    }
    let n = send!(array, "count" => usize);
    (0..n)
        .map(|i| send!(array, "objectAtIndex:", i; usize => Id))
        .collect()
}

pub unsafe fn number(on: bool) -> Id {
    send!(class("NSNumber"), "numberWithBool:", on as i8; i8 => Id)
}

pub unsafe fn app() -> Id {
    send!(class("NSApplication"), "sharedApplication" => Id)
}

/// Send `obj` a message of its own, taking one object, after `secs`.
pub unsafe fn later(obj: Id, name: &str, arg: Id, secs: f64) {
    send!(obj, "performSelector:withObject:afterDelay:",
        sel(name); Sel, arg; Id, secs; f64 => ());
}

/// A class of our own that extends `parent`, with these methods and protocols.
pub unsafe fn define(
    name: &str,
    parent: &str,
    methods: &[(&str, Imp, &str)],
    protocols: &[&str],
) -> Id {
    let n = CString::new(name).unwrap_or_default();
    let cls = objc_allocateClassPair(class(parent), n.as_ptr(), 0);
    if cls.is_null() {
        return class(name); // defined already
    }
    for (s, imp, types) in methods {
        let t = CString::new(*types).unwrap_or_default();
        class_addMethod(cls, sel(s), *imp, t.as_ptr());
    }
    for p in protocols {
        let pn = CString::new(*p).unwrap_or_default();
        let proto = objc_getProtocol(pn.as_ptr());
        if !proto.is_null() {
            class_addProtocol(cls, proto);
        }
    }
    objc_registerClassPair(cls);
    cls
}

/// A method that gives a rectangle. A struct this size comes back through
/// memory on Intel Macs.
pub unsafe fn rect(obj: Id, name: &str) -> Rect {
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(clippy::missing_transmute_annotations)]
        let f: unsafe extern "C" fn(*mut Rect, Id, Sel) =
            std::mem::transmute(objc_msgSend_stret as unsafe extern "C" fn());
        let mut r = Rect {
            at: Point { x: 0.0, y: 0.0 },
            size: Size { w: 0.0, h: 0.0 },
        };
        f(&mut r, obj, sel(name));
        r
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        send!(obj, name => Rect)
    }
}

/// A block of our own that lives for the whole run and holds nothing, for
/// WebKit to call back with two objects.
#[repr(C)]
struct GlobalBlock {
    isa: *const c_void,
    flags: i32,
    reserved: i32,
    invoke: unsafe extern "C" fn(Id, Id, Id),
    descriptor: *const [usize; 2],
}

pub fn block(invoke: unsafe extern "C" fn(Id, Id, Id)) -> Id {
    let descriptor = Box::leak(Box::new([0usize, std::mem::size_of::<GlobalBlock>()]));
    Box::leak(Box::new(GlobalBlock {
        isa: std::ptr::addr_of!(_NSConcreteGlobalBlock),
        flags: 1 << 28, // global: copying it gives it back
        reserved: 0,
        invoke,
        descriptor,
    })) as *const GlobalBlock as Id
}

/// Call a block WebKit gave, with one argument.
pub unsafe fn answer<T>(block: Id, value: T) {
    #[repr(C)]
    struct Block<T> {
        isa: *const c_void,
        flags: i32,
        reserved: i32,
        invoke: unsafe extern "C" fn(Id, T),
    }
    if !block.is_null() {
        ((*(block as *const Block<T>)).invoke)(block, value);
    }
}
