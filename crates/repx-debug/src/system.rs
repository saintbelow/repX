//! What this computer's system says about its processes: the list to attach
//! to, a process's open handles, and its memory map. Linux tells through
//! `/proc`; macOS through `libproc` in its C library, called directly. Every
//! answer comes from another program's state, so each is read defensively
//! and an empty list means the system wouldn't say.

use crate::remote::Region;

/// A process to attach to.
#[derive(Clone, Debug, PartialEq)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    pub uid: u32,
    pub name: String,
    /// The program's path, where the system shows it.
    pub path: String,
}

/// An open file, socket or other handle of a process.
#[derive(Clone, Debug, PartialEq)]
pub struct Handle {
    pub fd: i32,
    /// `file`, `socket`, `pipe`, `kqueue` and so on.
    pub kind: String,
    /// The file's path, or what the system names it.
    pub name: String,
}

/// Every process this user can see, lowest id first.
pub fn processes() -> Vec<Process> {
    let mut v = imp::processes();
    v.sort_by_key(|p| p.pid);
    v
}

/// A process's open handles, by number.
pub fn handles(pid: u32) -> Vec<Handle> {
    let mut v = imp::handles(pid);
    v.sort_by_key(|h| h.fd);
    v
}

/// A process's memory map, where the system shows it (Linux).
pub fn maps(pid: u32) -> Vec<Region> {
    imp::maps(pid)
}

/// The id of this user, to pick out processes they can debug.
pub fn me() -> u32 {
    imp::me()
}

/// Lines of `/proc/PID/maps`, as regions.
pub fn parse_maps(text: &str) -> Vec<Region> {
    text.lines()
        .filter_map(|l| {
            // Five fields, then the path, which may have spaces.
            let mut rest = l;
            let mut f = Vec::new();
            for _ in 0..5 {
                rest = rest.trim_start();
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                f.push(&rest[..end]);
                rest = &rest[end..];
            }
            let (a, b) = f[0].split_once('-')?;
            let (start, end) = (
                u64::from_str_radix(a, 16).ok()?,
                u64::from_str_radix(b, 16).ok()?,
            );
            if f[4].is_empty() {
                return None;
            }
            Some(Region {
                start,
                size: end.checked_sub(start)?,
                perms: f[1].chars().take(3).collect(),
                name: rest.trim().to_string(),
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs;

    pub fn me() -> u32 {
        status_field(
            &fs::read_to_string("/proc/self/status").unwrap_or_default(),
            "Uid:",
        )
    }

    fn status_field(s: &str, key: &str) -> u32 {
        s.lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap_or(0)
    }

    pub fn processes() -> Vec<Process> {
        let Ok(dir) = fs::read_dir("/proc") else {
            return vec![];
        };
        dir.filter_map(|e| {
            let pid: u32 = e.ok()?.file_name().to_str()?.parse().ok()?;
            let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
            Some(Process {
                pid,
                parent: status_field(&status, "PPid:"),
                uid: status_field(&status, "Uid:"),
                name: fs::read_to_string(format!("/proc/{pid}/comm"))
                    .unwrap_or_default()
                    .trim()
                    .to_string(),
                path: fs::read_link(format!("/proc/{pid}/exe"))
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            })
        })
        .take(100_000)
        .collect()
    }

    pub fn handles(pid: u32) -> Vec<Handle> {
        let Ok(dir) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            return vec![];
        };
        dir.filter_map(|e| {
            let e = e.ok()?;
            let fd: i32 = e.file_name().to_str()?.parse().ok()?;
            let to = fs::read_link(e.path()).ok()?.to_string_lossy().into_owned();
            let kind = if to.starts_with("socket:") {
                "socket"
            } else if to.starts_with("pipe:") {
                "pipe"
            } else if to.starts_with("anon_inode:") {
                "anon"
            } else if to.starts_with("/dev/") {
                "device"
            } else {
                "file"
            };
            Some(Handle {
                fd,
                kind: kind.into(),
                name: to,
            })
        })
        .take(100_000)
        .collect()
    }

    pub fn maps(pid: u32) -> Vec<Region> {
        parse_maps(&fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::os::raw::{c_int, c_void};

    extern "C" {
        fn proc_listallpids(buffer: *mut c_void, size: c_int) -> c_int;
        fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            size: c_int,
        ) -> c_int;
        fn proc_pidfdinfo(
            pid: c_int,
            fd: c_int,
            flavor: c_int,
            buffer: *mut c_void,
            size: c_int,
        ) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, size: u32) -> c_int;
        fn getuid() -> u32;
    }

    const PROC_PIDLISTFDS: c_int = 1;
    const PROC_PIDTBSDINFO: c_int = 3;
    const PROC_PIDFDVNODEPATHINFO: c_int = 2;
    /// `struct proc_bsdinfo`.
    const BSDINFO: usize = 136;
    /// `struct vnode_fdinfowithpath`: the path starts after the file and
    /// vnode information.
    const VNODE_PATH: usize = 1200;
    const PATH_AT: usize = 176;

    pub fn me() -> u32 {
        // SAFETY: getuid has no arguments and can't fail.
        unsafe { getuid() }
    }

    fn text(b: &[u8]) -> String {
        let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..n]).into_owned()
    }

    pub fn processes() -> Vec<Process> {
        let mut pids = vec![0i32; 8192];
        // SAFETY: the buffer is as large as the size given, in bytes.
        let n = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), (pids.len() * 4) as c_int) };
        if n <= 0 {
            return vec![];
        }
        pids.truncate(n as usize);
        pids.into_iter()
            .filter(|&p| p > 0)
            .filter_map(|pid| {
                let mut info = [0u8; BSDINFO];
                // SAFETY: the buffer holds one proc_bsdinfo.
                let got = unsafe {
                    proc_pidinfo(
                        pid,
                        PROC_PIDTBSDINFO,
                        0,
                        info.as_mut_ptr().cast(),
                        BSDINFO as c_int,
                    )
                };
                let word =
                    |at: usize| u32::from_le_bytes(info[at..at + 4].try_into().unwrap_or([0; 4]));
                let mut path = [0u8; 4096];
                // SAFETY: the buffer is as large as the size given.
                let p = unsafe { proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
                let path = if p > 0 {
                    text(&path[..p as usize])
                } else {
                    String::new()
                };
                if got as usize != BSDINFO {
                    // Another user's process: only its id and path can be read.
                    return (!path.is_empty()).then(|| Process {
                        pid: pid as u32,
                        parent: 0,
                        uid: u32::MAX,
                        name: path.rsplit('/').next().unwrap_or("").to_string(),
                        path: path.clone(),
                    });
                }
                let (comm, name) = (text(&info[48..64]), text(&info[64..96]));
                Some(Process {
                    pid: pid as u32,
                    parent: word(16),
                    uid: word(20),
                    name: if name.is_empty() { comm } else { name },
                    path,
                })
            })
            .collect()
    }

    pub fn handles(pid: u32) -> Vec<Handle> {
        let mut fds = vec![0u8; 8 * 4096];
        // SAFETY: the buffer is as large as the size given.
        let n = unsafe {
            proc_pidinfo(
                pid as c_int,
                PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                fds.len() as c_int,
            )
        };
        if n <= 0 {
            return vec![];
        }
        fds.truncate(n as usize);
        fds.chunks_exact(8)
            .map(|c| {
                let fd = i32::from_le_bytes(c[..4].try_into().unwrap_or([0; 4]));
                let kind = u32::from_le_bytes(c[4..].try_into().unwrap_or([0; 4]));
                let (kind, mut name) = match kind {
                    1 => ("file", String::new()),
                    2 => ("socket", "socket".into()),
                    3 => ("shared memory", "POSIX shared memory".into()),
                    4 => ("semaphore", "POSIX semaphore".into()),
                    5 => ("kqueue", "kqueue".into()),
                    6 => ("pipe", "pipe".into()),
                    7 => ("fsevents", "file system events".into()),
                    _ => ("other", format!("kind {kind}")),
                };
                if kind == "file" {
                    let mut b = vec![0u8; VNODE_PATH];
                    // SAFETY: the buffer holds one vnode_fdinfowithpath.
                    let got = unsafe {
                        proc_pidfdinfo(
                            pid as c_int,
                            fd,
                            PROC_PIDFDVNODEPATHINFO,
                            b.as_mut_ptr().cast(),
                            VNODE_PATH as c_int,
                        )
                    };
                    if got as usize == VNODE_PATH {
                        name = text(&b[PATH_AT..]);
                    }
                }
                Handle {
                    fd,
                    kind: kind.into(),
                    name,
                }
            })
            .collect()
    }

    pub fn maps(_: u32) -> Vec<Region> {
        // Apple's debug server describes memory itself.
        vec![]
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use super::*;
    pub fn me() -> u32 {
        0
    }
    pub fn processes() -> Vec<Process> {
        vec![]
    }
    pub fn handles(_: u32) -> Vec<Handle> {
        vec![]
    }
    pub fn maps(_: u32) -> Vec<Region> {
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_lines_become_regions() {
        let m = parse_maps(
            "55d0c0a00000-55d0c0a01000 r--p 00000000 08:01 1234   /usr/bin/my prog\n\
             7ffd1000-7ffd2000 rw-p 00000000 00:00 0                          [stack]\n\
             7f0000000000-7f0000001000 ---p 00000000 00:00 0 \n\
             junk\nffff-1 rw-p 0 0 0\n",
        );
        assert_eq!(m.len(), 3, "{m:?}");
        assert_eq!(
            (m[0].start, m[0].size, &*m[0].perms),
            (0x55d0c0a00000, 0x1000, "r--")
        );
        assert_eq!(m[0].name, "/usr/bin/my prog");
        assert_eq!(m[1].name, "[stack]");
        assert!(m[1].writable() && !m[2].readable() && m[2].name.is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn this_process_is_listed_with_its_open_files() {
        let me_ = std::process::id();
        let all = processes();
        let p = all
            .iter()
            .find(|p| p.pid == me_)
            .expect("this process is listed");
        assert_eq!(p.uid, me());
        assert!(!p.name.is_empty(), "{p:?}");
        assert!(p.parent > 0);
        let dir = std::env::temp_dir().join(format!("repx-handles-{me_}"));
        let f = std::fs::File::create(&dir).unwrap();
        let canon = std::fs::canonicalize(&dir).unwrap();
        let h = handles(me_);
        assert!(
            h.iter()
                .any(|h| h.kind == "file" && std::path::Path::new(&h.name) == canon),
            "{canon:?} in {h:?}"
        );
        drop(f);
        let _ = std::fs::remove_file(&dir);
        #[cfg(target_os = "linux")]
        assert!(maps(me_).iter().any(|r| r.name == "[stack]"));
    }
}
