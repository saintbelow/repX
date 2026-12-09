//! GGUF: the model file format of llama.cpp / Ollama / LM Studio.
//!
//! A GGUF file is a header, a key/value metadata table (architecture,
//! hyper-parameters, the whole tokenizer), a tensor directory, and then the
//! tensor data at an aligned offset. Everything here is bounds-checked: a
//! truncated or hostile file yields an error, never a panic or an
//! out-of-range read.
//!
//! On unix the file is memory-mapped, so a 20 GB model is paged in on demand
//! instead of being copied into RAM; elsewhere (and in the browser) the bytes
//! are owned.

use crate::quant::GgmlType;
use std::fmt;
use std::ops::Deref;
use std::path::Path;

#[derive(Debug)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub(crate) fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error(msg.into()))
}

// ---------------------------------------------------------------------------
// Backing bytes
// ---------------------------------------------------------------------------

/// The file's bytes: mapped read-only, or owned.
pub enum Bytes {
    #[cfg(unix)]
    Mapped(Mmap),
    Owned(Vec<u8>),
}

impl Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            #[cfg(unix)]
            Bytes::Mapped(m) => m,
            Bytes::Owned(v) => v,
        }
    }
}

/// A read-only private mapping of a whole file (`mmap(2)` via FFI, so no
/// libc crate). Modifying the file while it is mapped is the caller's
/// problem, as with every mmap-based model loader.
#[cfg(unix)]
pub struct Mmap {
    ptr: *const u8,
    len: usize,
}

// The mapping is read-only and lives until drop.
#[cfg(unix)]
unsafe impl Send for Mmap {}
#[cfg(unix)]
unsafe impl Sync for Mmap {}

#[cfg(unix)]
mod sys {
    use std::ffi::c_void;
    extern "C" {
        pub fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            off: i64,
        ) -> *mut c_void;
        pub fn munmap(addr: *mut c_void, len: usize) -> i32;
    }
    pub const PROT_READ: i32 = 1;
    // MAP_PRIVATE is 0x02 on Linux, macOS, and the BSDs.
    pub const MAP_PRIVATE: i32 = 2;
}

#[cfg(unix)]
impl Mmap {
    pub fn open(path: &Path) -> std::io::Result<Mmap> {
        use std::os::unix::io::AsRawFd;
        let f = std::fs::File::open(path)?;
        let len = usize::try_from(f.metadata()?.len())
            .map_err(|_| std::io::Error::other("file too large to map"))?;
        if len == 0 {
            return Err(std::io::Error::other("empty file"));
        }
        // SAFETY: a fresh read-only private mapping of an open file; the fd
        // may be closed afterwards (the mapping keeps its own reference).
        let p = unsafe {
            sys::mmap(
                std::ptr::null_mut(),
                len,
                sys::PROT_READ,
                sys::MAP_PRIVATE,
                f.as_raw_fd(),
                0,
            )
        };
        if p as isize == -1 || p.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Mmap {
            ptr: p as *const u8,
            len,
        })
    }
}

#[cfg(unix)]
impl Deref for Mmap {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: ptr/len describe a live read-only mapping owned by self.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

#[cfg(unix)]
impl Drop for Mmap {
    fn drop(&mut self) {
        // SAFETY: unmapping exactly what open() mapped.
        unsafe {
            sys::munmap(self.ptr as *mut _, self.len);
        }
    }
}

// ---------------------------------------------------------------------------
// Metadata values
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    U8(u8),
    I8(i8),
    U16(u16),
    I16(i16),
    U32(u32),
    I32(i32),
    F32(f32),
    Bool(bool),
    Str(String),
    Arr(Vec<Value>),
    U64(u64),
    I64(i64),
    F64(f64),
}

impl Value {
    pub fn as_u64(&self) -> Option<u64> {
        Some(match *self {
            Value::U8(v) => v as u64,
            Value::U16(v) => v as u64,
            Value::U32(v) => v as u64,
            Value::U64(v) => v,
            Value::I8(v) if v >= 0 => v as u64,
            Value::I16(v) if v >= 0 => v as u64,
            Value::I32(v) if v >= 0 => v as u64,
            Value::I64(v) if v >= 0 => v as u64,
            Value::Bool(b) => b as u64,
            _ => return None,
        })
    }

    pub fn as_f64(&self) -> Option<f64> {
        Some(match *self {
            Value::F32(v) => v as f64,
            Value::F64(v) => v,
            _ => return self.as_u64().map(|v| v as f64),
        })
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            Value::Bool(b) => Some(b),
            _ => self.as_u64().map(|v| v != 0),
        }
    }
}

/// One tensor in the directory: shape (innermost first, as GGUF stores it),
/// element type, and its absolute byte range in the file.
#[derive(Clone, Debug)]
pub struct TensorInfo {
    pub name: String,
    pub dims: Vec<u64>,
    pub ty: GgmlType,
    pub offset: usize,
    pub size: usize,
}

impl TensorInfo {
    pub fn elements(&self) -> u64 {
        self.dims.iter().product()
    }
}

/// A parsed GGUF file.
pub struct Gguf {
    pub version: u32,
    pub meta: Vec<(String, Value)>,
    pub tensors: Vec<TensorInfo>,
    pub bytes: Bytes,
}

impl Gguf {
    /// Map (unix) or read a file and parse it.
    pub fn open(path: &Path) -> Result<Gguf, Error> {
        #[cfg(unix)]
        let bytes =
            Bytes::Mapped(Mmap::open(path).map_err(|e| Error(format!("{}: {e}", path.display())))?);
        #[cfg(not(unix))]
        let bytes = Bytes::Owned(
            std::fs::read(path).map_err(|e| Error(format!("{}: {e}", path.display())))?,
        );
        Gguf::parse(bytes)
    }

    pub fn from_vec(v: Vec<u8>) -> Result<Gguf, Error> {
        Gguf::parse(Bytes::Owned(v))
    }

    pub fn parse(bytes: Bytes) -> Result<Gguf, Error> {
        let (version, meta, tensors) = {
            let mut r = Reader { b: &bytes, p: 0 };
            if r.take(4)? != b"GGUF" {
                return err("not a GGUF file (bad magic)");
            }
            let version = r.u32()?;
            if !(2..=3).contains(&version) {
                return err(format!("GGUF version {version} is not supported (2 or 3)"));
            }
            let n_tensors = r.u64()?;
            let n_kv = r.u64()?;
            // Every entry takes at least a few bytes; reject counts the file
            // can't possibly hold before allocating for them.
            if n_tensors > (r.b.len() / 24) as u64 || n_kv > (r.b.len() / 12) as u64 {
                return err("GGUF header counts exceed the file size");
            }
            let mut meta = Vec::with_capacity(n_kv as usize);
            for _ in 0..n_kv {
                let k = r.string()?;
                let t = r.u32()?;
                let v = r.value(t, 0)?;
                meta.push((k, v));
            }
            let align = meta
                .iter()
                .find(|(k, _)| k == "general.alignment")
                .and_then(|(_, v)| v.as_u64())
                .unwrap_or(32) as usize;
            if align == 0 || !align.is_power_of_two() || align > 1 << 20 {
                return err(format!("bad general.alignment {align}"));
            }
            let mut raw = Vec::with_capacity(n_tensors as usize);
            for _ in 0..n_tensors {
                let name = r.string()?;
                let nd = r.u32()?;
                if nd == 0 || nd > 4 {
                    return err(format!("tensor {name}: {nd} dimensions"));
                }
                let mut dims = Vec::with_capacity(nd as usize);
                for _ in 0..nd {
                    dims.push(r.u64()?);
                }
                let ty_raw = r.u32()?;
                let off = r.u64()?;
                raw.push((name, dims, ty_raw, off));
            }
            let data_start = r.p.div_ceil(align) * align;
            let mut tensors = Vec::with_capacity(raw.len());
            for (name, dims, ty_raw, off) in raw {
                let ty = GgmlType::from_u32(ty_raw).ok_or_else(|| {
                    Error(format!(
                        "tensor {name}: ggml type {ty_raw} is not supported"
                    ))
                })?;
                let elems = dims
                    .iter()
                    .try_fold(1u64, |a, &d| a.checked_mul(d))
                    .ok_or_else(|| Error(format!("tensor {name}: shape overflows")))?;
                let bs = ty.block_size() as u64;
                if dims[0] % bs != 0 {
                    return err(format!(
                        "tensor {name}: row length {} is not a multiple of the {} block size {bs}",
                        dims[0],
                        ty.name()
                    ));
                }
                let size = (elems / bs)
                    .checked_mul(ty.type_size() as u64)
                    .ok_or_else(|| Error(format!("tensor {name}: size overflows")))?;
                let start = (data_start as u64)
                    .checked_add(off)
                    .ok_or_else(|| Error(format!("tensor {name}: offset overflows")))?;
                let end = start
                    .checked_add(size)
                    .ok_or_else(|| Error(format!("tensor {name}: offset overflows")))?;
                if end > bytes.len() as u64 {
                    return err(format!(
                        "tensor {name}: data at 0x{start:x}..0x{end:x} is past the end of the file (0x{:x}) — truncated download?",
                        bytes.len()
                    ));
                }
                tensors.push(TensorInfo {
                    name,
                    dims,
                    ty,
                    offset: start as usize,
                    size: size as usize,
                });
            }
            (version, meta, tensors)
        };
        Ok(Gguf {
            version,
            meta,
            tensors,
            bytes,
        })
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.meta.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Value::as_str)
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(Value::as_u64)
    }

    pub fn get_f64(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(Value::as_f64)
    }

    pub fn tensor(&self, name: &str) -> Option<&TensorInfo> {
        self.tensors.iter().find(|t| t.name == name)
    }

    /// The bytes of a tensor (always in range: checked at parse time).
    pub fn data(&self, t: &TensorInfo) -> &[u8] {
        &self.bytes[t.offset..t.offset + t.size]
    }

    /// The tensor as f32 values (for small F32/F16/BF16 tensors: norms,
    /// biases, routers). Quantized tensors are dequantized.
    pub fn f32s(&self, t: &TensorInfo) -> Vec<f32> {
        let n = t.elements() as usize;
        let mut out = vec![0f32; n];
        let row = t.dims[0] as usize;
        let rb = t.ty.row_bytes(row);
        let data = self.data(t);
        for (i, chunk) in out.chunks_mut(row).enumerate() {
            crate::quant::dequant_row(t.ty, &data[i * rb..(i + 1) * rb], chunk);
        }
        out
    }
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self
            .p
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| Error(format!("GGUF truncated at 0x{:x}", self.p)))?;
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn string(&mut self) -> Result<String, Error> {
        let n = self.u64()?;
        if n > self.b.len() as u64 {
            return err(format!("GGUF string length {n} exceeds the file"));
        }
        Ok(String::from_utf8_lossy(self.take(n as usize)?).into_owned())
    }
    fn value(&mut self, t: u32, depth: u32) -> Result<Value, Error> {
        Ok(match t {
            0 => Value::U8(self.arr::<1>()?[0]),
            1 => Value::I8(self.arr::<1>()?[0] as i8),
            2 => Value::U16(u16::from_le_bytes(self.arr()?)),
            3 => Value::I16(i16::from_le_bytes(self.arr()?)),
            4 => Value::U32(self.u32()?),
            5 => Value::I32(i32::from_le_bytes(self.arr()?)),
            6 => Value::F32(f32::from_le_bytes(self.arr()?)),
            7 => Value::Bool(self.arr::<1>()?[0] != 0),
            8 => Value::Str(self.string()?),
            9 => {
                if depth > 2 {
                    return err("GGUF arrays nested too deeply");
                }
                let et = self.u32()?;
                let n = self.u64()?;
                if n > (self.b.len() - self.p) as u64 {
                    return err(format!("GGUF array of {n} items exceeds the file"));
                }
                let mut v = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    v.push(self.value(et, depth + 1)?);
                }
                Value::Arr(v)
            }
            10 => Value::U64(self.u64()?),
            11 => Value::I64(i64::from_le_bytes(self.arr()?)),
            12 => Value::F64(f64::from_le_bytes(self.arr()?)),
            _ => return err(format!("GGUF value type {t} is unknown")),
        })
    }
}

// ---------------------------------------------------------------------------
// Writer (tests and tooling: build small models in memory)
// ---------------------------------------------------------------------------

/// Builds a GGUF v3 file in memory. Used by tests to make tiny models whose
/// every number is known.
#[derive(Default)]
pub struct Writer {
    meta: Vec<(String, Value)>,
    tensors: Vec<(String, Vec<u64>, GgmlType, Vec<u8>)>,
}

impl Writer {
    pub fn kv(&mut self, k: &str, v: Value) -> &mut Self {
        self.meta.push((k.to_string(), v));
        self
    }

    pub fn tensor(&mut self, name: &str, dims: &[u64], ty: GgmlType, data: Vec<u8>) -> &mut Self {
        self.tensors
            .push((name.to_string(), dims.to_vec(), ty, data));
        self
    }

    pub fn finish(&self) -> Vec<u8> {
        fn s(o: &mut Vec<u8>, x: &str) {
            o.extend((x.len() as u64).to_le_bytes());
            o.extend(x.as_bytes());
        }
        fn v(o: &mut Vec<u8>, x: &Value) {
            match x {
                Value::U8(a) => o.push(*a),
                Value::I8(a) => o.push(*a as u8),
                Value::U16(a) => o.extend(a.to_le_bytes()),
                Value::I16(a) => o.extend(a.to_le_bytes()),
                Value::U32(a) => o.extend(a.to_le_bytes()),
                Value::I32(a) => o.extend(a.to_le_bytes()),
                Value::F32(a) => o.extend(a.to_le_bytes()),
                Value::Bool(a) => o.push(*a as u8),
                Value::Str(a) => s(o, a),
                Value::Arr(a) => {
                    o.extend(a.first().map_or(4u32, tag).to_le_bytes());
                    o.extend((a.len() as u64).to_le_bytes());
                    for e in a {
                        v(o, e);
                    }
                }
                Value::U64(a) => o.extend(a.to_le_bytes()),
                Value::I64(a) => o.extend(a.to_le_bytes()),
                Value::F64(a) => o.extend(a.to_le_bytes()),
            }
        }
        fn tag(x: &Value) -> u32 {
            match x {
                Value::U8(_) => 0,
                Value::I8(_) => 1,
                Value::U16(_) => 2,
                Value::I16(_) => 3,
                Value::U32(_) => 4,
                Value::I32(_) => 5,
                Value::F32(_) => 6,
                Value::Bool(_) => 7,
                Value::Str(_) => 8,
                Value::Arr(_) => 9,
                Value::U64(_) => 10,
                Value::I64(_) => 11,
                Value::F64(_) => 12,
            }
        }
        let mut o = b"GGUF".to_vec();
        o.extend(3u32.to_le_bytes());
        o.extend((self.tensors.len() as u64).to_le_bytes());
        o.extend((self.meta.len() as u64).to_le_bytes());
        for (k, x) in &self.meta {
            s(&mut o, k);
            o.extend(tag(x).to_le_bytes());
            v(&mut o, x);
        }
        let mut off = 0u64;
        let mut offs = Vec::new();
        for (name, dims, ty, data) in &self.tensors {
            s(&mut o, name);
            o.extend((dims.len() as u32).to_le_bytes());
            for d in dims {
                o.extend(d.to_le_bytes());
            }
            o.extend(ty.id().to_le_bytes());
            o.extend(off.to_le_bytes());
            offs.push(off);
            off = (off + data.len() as u64).div_ceil(32) * 32;
        }
        let start = o.len().div_ceil(32) * 32;
        o.resize(start, 0);
        for ((_, _, _, data), off) in self.tensors.iter().zip(offs) {
            o.resize(start + off as usize, 0);
            o.extend(data);
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny() -> Vec<u8> {
        let mut w = Writer::default();
        w.kv("general.architecture", Value::Str("llama".into()))
            .kv("llama.block_count", Value::U32(2))
            .kv(
                "tokenizer.ggml.tokens",
                Value::Arr(vec![Value::Str("a".into()), Value::Str("b".into())]),
            )
            .tensor(
                "w",
                &[4, 2],
                GgmlType::F32,
                [1f32, 2., 3., 4., 5., 6., 7., 8.]
                    .iter()
                    .flat_map(|x| x.to_le_bytes())
                    .collect(),
            );
        w.finish()
    }

    #[test]
    fn roundtrips_metadata_and_tensors() {
        let g = Gguf::from_vec(tiny()).unwrap();
        assert_eq!(g.version, 3);
        assert_eq!(g.get_str("general.architecture"), Some("llama"));
        assert_eq!(g.get_u64("llama.block_count"), Some(2));
        let t = g.tensor("w").unwrap();
        assert_eq!(t.dims, vec![4, 2]);
        assert_eq!(g.f32s(t), vec![1., 2., 3., 4., 5., 6., 7., 8.]);
        assert_eq!(t.offset % 32, 0);
    }

    #[test]
    fn hostile_input_is_an_error_not_a_panic() {
        let good = tiny();
        // Every truncation fails cleanly.
        for n in 0..good.len() {
            assert!(Gguf::from_vec(good[..n].to_vec()).is_err(), "len {n}");
        }
        // Every single-byte corruption parses or errors; never panics.
        for i in 0..good.len() {
            for x in [0x00, 0xff, 0x7f] {
                let mut b = good.clone();
                b[i] = x;
                let _ = Gguf::from_vec(b);
            }
        }
        assert!(Gguf::from_vec(b"GGUF\x09\0\0\0".to_vec()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn maps_a_file() {
        let path = std::env::temp_dir().join(format!("remx-test-{}.gguf", std::process::id()));
        std::fs::write(&path, tiny()).unwrap();
        let g = Gguf::open(&path).unwrap();
        assert!(matches!(g.bytes, Bytes::Mapped(_)));
        assert_eq!(g.f32s(g.tensor("w").unwrap())[7], 8.0);
        drop(g);
        std::fs::remove_file(path).unwrap();
    }
}
