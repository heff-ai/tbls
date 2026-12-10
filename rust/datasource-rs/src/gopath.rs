//! Go `path` / `path/filepath` (Unix) string functions and the file-system probes dburl
//! makes (`dburl.Stat`, `mode`, `OpenFile` + one `Read`).

use std::fs;
use std::io::Read;

/// Go `path.Clean` (identical to `filepath.Clean` on Unix).
pub fn clean(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let p = path.as_bytes();
    let rooted = p[0] == b'/';
    let n = p.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut r, mut dotdot) = (0usize, 0usize);
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        if p[r] == b'/' || (p[r] == b'.' && (r + 1 == n || p[r + 1] == b'/')) {
            // empty path element, or a . element
            r += 1;
        } else if p[r] == b'.' && p.get(r + 1) == Some(&b'.') && (r + 2 == n || p[r + 2] == b'/') {
            r += 2;
            if out.len() > dotdot {
                let mut w = out.len() - 1;
                while w > dotdot && out[w] != b'/' {
                    w -= 1;
                }
                out.truncate(w);
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && p[r] != b'/' {
                out.push(p[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        return ".".to_string();
    }
    // only ASCII bytes were removed/added, so this stays valid UTF-8
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Go `path.Join` / `filepath.Join` (Unix).
pub fn join(elems: &[&str]) -> String {
    let parts: Vec<&str> = elems.iter().copied().filter(|e| !e.is_empty()).collect();
    if parts.is_empty() {
        return String::new();
    }
    clean(&parts.join("/"))
}

/// Go `path.Split`: (dir incl. trailing slash, file).
pub fn split(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(i) => (&path[..=i], &path[i + 1..]),
        None => ("", path),
    }
}

/// Go `path.Dir` / `filepath.Dir` (Unix).
pub fn dir(path: &str) -> String {
    let (d, _) = split(path);
    clean(d)
}

/// Go `path.Base` / `filepath.Base` (Unix).
pub fn base(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let p = path.trim_end_matches('/');
    if p.is_empty() {
        return "/".to_string();
    }
    match p.rfind('/') {
        Some(i) => p[i + 1..].to_string(),
        None => p.to_string(),
    }
}

/// Go `filepath.Ext` (the running OS's separators).
pub fn ext(path: &str) -> &str {
    if cfg!(windows) {
        let e = gosys::filepath::Windows.ext(path);
        return &path[path.len() - e.len()..];
    }
    let b = path.as_bytes();
    let mut i = b.len();
    while i > 0 {
        i -= 1;
        if b[i] == b'/' {
            break;
        }
        if b[i] == b'.' {
            return &path[i..];
        }
    }
    ""
}

/// Go `fs.ValidPath`.
fn valid_path(name: &str) -> bool {
    if name == "." {
        return true;
    }
    name.split('/')
        .all(|e| !e.is_empty() && e != "." && e != "..")
}

/// What `os.Stat` reports about a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Dir,
    Socket,
    Other,
}

/// `dburl.Stat`: `fs.Stat(os.DirFS(filepath.Dir(name)), filepath.Base(name))` (`filepath`:
/// the running OS's rules).
pub fn dburl_stat(name: &str) -> Option<FileKind> {
    let full = if cfg!(windows) {
        // dirFS.join: filepathlite.Localize (no `:`, `\`, NUL or reserved device name), then
        // the root and the name joined with `\`.
        use gosys::filepath::Windows as W;
        let (d, b) = (W.dir(name), W.base(name));
        if d.is_empty() || !valid_path(&b) || d.contains('\0') {
            return None;
        }
        let b = W.localize(&b)?;
        if d.ends_with(['\\', '/']) {
            format!("{d}{b}")
        } else {
            format!("{d}\\{b}")
        }
    } else {
        let d = dir(name);
        let b = base(name);
        if d.is_empty() || !valid_path(&b) || b.contains('\0') || d.contains('\0') {
            return None;
        }
        if d.ends_with('/') {
            format!("{d}{b}")
        } else {
            format!("{d}/{b}")
        }
    };
    let md = fs::metadata(full).ok()?;
    let ft = md.file_type();
    Some(if ft.is_dir() {
        FileKind::Dir
    } else if is_socket(&ft) {
        FileKind::Socket
    } else {
        FileKind::Other
    })
}

#[cfg(unix)]
fn is_socket(ft: &fs::FileType) -> bool {
    use std::os::unix::fs::FileTypeExt;
    ft.is_socket()
}

#[cfg(not(unix))]
fn is_socket(_ft: &fs::FileType) -> bool {
    false
}

/// `dburl.OpenFile` + one 64-byte `Read`. `None` when the open fails; otherwise the
/// bytes the single read returned (empty on a read error, as Go's `n == 0`).
pub fn read_header(name: &str) -> Option<Vec<u8>> {
    if name.contains('\0') {
        return None;
    }
    // os.OpenFile("") fails with ENOENT, as does File::open("")
    let mut f = fs::File::open(name).ok()?;
    let mut buf = [0u8; 64];
    let n = f.read(&mut buf).unwrap_or_default();
    Some(buf[..n].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_cases() {
        for (i, o) in [
            ("", "."),
            ("abc", "abc"),
            ("abc/def/", "abc/def"),
            ("a/b/../c", "a/c"),
            ("/../x", "/x"),
            ("../../x", "../../x"),
            ("./", "."),
            ("//a//b/", "/a/b"),
            ("a/../..", ".."),
            ("/", "/"),
        ] {
            assert_eq!(clean(i), o, "{i}");
        }
        assert_eq!(dir("a/"), "a");
        assert_eq!(base("a/"), "a");
        assert_eq!(base("/"), "/");
        assert_eq!(base(""), ".");
        assert_eq!(ext("a/b.c/d"), "");
        assert_eq!(ext("x.db"), ".db");
    }
}
