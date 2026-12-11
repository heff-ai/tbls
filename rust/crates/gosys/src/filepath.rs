//! `path/filepath` (and `internal/filepathlite`) of Go 1.27.3 for Unix and Windows.
//!
//! [`Unix`] and [`Windows`] are the two rule sets (byte-for-byte ports of `path.go`,
//! `path_unix.go` and `path_windows.go`); [`NATIVE`] is the running OS's, which the free
//! functions use. Go strings are bytes; these functions only cut and insert ASCII bytes, so
//! valid UTF-8 stays valid.

/// One OS's path rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rules {
    /// linux, darwin: `/`, list separator `:`.
    Unix,
    /// windows: `\` (and `/`) separators, volume names, list separator `;` with quotes.
    Windows,
}

pub use Rules::{Unix, Windows};

/// The running OS's rules.
pub const NATIVE: Rules = if cfg!(windows) { Windows } else { Unix };

fn sub(s: &[u8], from: usize, to: usize) -> &[u8] {
    s.get(from..to).unwrap_or_default()
}

fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

fn string(b: Vec<u8>) -> String {
    String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn to_upper(c: u8) -> u8 {
    c.to_ascii_uppercase()
}

impl Rules {
    /// `filepath.Separator`.
    pub fn separator(self) -> u8 {
        match self {
            Unix => b'/',
            Windows => b'\\',
        }
    }

    /// `filepath.ListSeparator`.
    pub fn list_separator(self) -> u8 {
        match self {
            Unix => b':',
            Windows => b';',
        }
    }

    /// `os.IsPathSeparator`.
    pub fn is_sep(self, c: u8) -> bool {
        match self {
            Unix => c == b'/',
            Windows => c == b'\\' || c == b'/',
        }
    }

    fn cut_path(self, p: &[u8]) -> (&[u8], &[u8], bool) {
        match p.iter().position(|&c| self.is_sep(c)) {
            Some(i) => (sub(p, 0, i), sub(p, i + 1, p.len()), true),
            None => (p, &[], false),
        }
    }

    fn path_has_prefix_fold(self, s: &[u8], prefix: &[u8]) -> bool {
        if s.len() < prefix.len() {
            return false;
        }
        for (i, &pc) in prefix.iter().enumerate() {
            if self.is_sep(pc) {
                if !self.is_sep(at(s, i)) {
                    return false;
                }
            } else if to_upper(pc) != to_upper(at(s, i)) {
                return false;
            }
        }
        if s.len() > prefix.len() && !self.is_sep(at(s, prefix.len())) {
            return false;
        }
        true
    }

    fn unc_len(self, path: &[u8], prefix_len: usize) -> usize {
        let mut count = 0;
        for i in prefix_len..path.len() {
            if self.is_sep(at(path, i)) {
                count += 1;
                if count == 2 {
                    return i;
                }
            }
        }
        path.len()
    }

    fn valid_volume_name_len(self, path: &[u8], n: usize) -> usize {
        let mut p = sub(path, 0, n);
        while !p.is_empty() {
            let (part, rest, _) = self.cut_path(p);
            if part == b".." {
                return 0;
            }
            p = rest;
        }
        n
    }

    fn volume_name_len_bytes(self, path: &[u8]) -> usize {
        if self == Unix {
            return 0;
        }
        if path.len() >= 2 && at(path, 1) == b':' {
            return 2;
        }
        if path.is_empty() || !self.is_sep(at(path, 0)) {
            return 0;
        }
        if self.path_has_prefix_fold(path, br"\\.")
            || self.path_has_prefix_fold(path, br"\\?")
            || self.path_has_prefix_fold(path, br"\??")
        {
            if path.len() == 3 {
                return 3;
            }
            if self.path_has_prefix_fold(sub(path, 4, path.len()), b"UNC") {
                return self.valid_volume_name_len(path, self.unc_len(path, br"\\.\UNC\".len()));
            }
            let (_, rest, ok) = self.cut_path(sub(path, 4, path.len()));
            if !ok {
                return self.valid_volume_name_len(path, path.len());
            }
            return self.valid_volume_name_len(path, path.len() - rest.len() - 1);
        }
        if path.len() >= 2 && self.is_sep(at(path, 1)) {
            return self.valid_volume_name_len(path, self.unc_len(path, 2));
        }
        0
    }

    /// `filepathlite.VolumeNameLen`.
    pub fn volume_name_len(self, path: &str) -> usize {
        self.volume_name_len_bytes(path.as_bytes())
    }

    /// `filepath.VolumeName`.
    pub fn volume_name(self, path: &str) -> String {
        let n = self.volume_name_len(path);
        self.from_slash(&string(sub(path.as_bytes(), 0, n).to_vec()))
    }

    /// `filepath.IsAbs`.
    pub fn is_abs(self, path: &str) -> bool {
        let p = path.as_bytes();
        match self {
            Unix => p.first() == Some(&b'/'),
            Windows => {
                let l = self.volume_name_len_bytes(p);
                if l == 0 {
                    return false;
                }
                if self.is_sep(at(p, 0)) && self.is_sep(at(p, 1)) {
                    return true;
                }
                let rest = sub(p, l, p.len());
                !rest.is_empty() && self.is_sep(at(rest, 0))
            }
        }
    }

    /// `filepath.FromSlash`.
    pub fn from_slash(self, path: &str) -> String {
        match self {
            Unix => path.to_string(),
            Windows => path.replace('/', "\\"),
        }
    }

    /// `filepath.ToSlash`.
    pub fn to_slash(self, path: &str) -> String {
        match self {
            Unix => path.to_string(),
            Windows => path.replace('\\', "/"),
        }
    }

    /// `filepath.Clean`.
    pub fn clean(self, path: &str) -> String {
        let original = path.as_bytes();
        let vol_len = self.volume_name_len_bytes(original);
        let p = sub(original, vol_len, original.len());
        if p.is_empty() {
            if vol_len > 1 && self.is_sep(at(original, 0)) && self.is_sep(at(original, 1)) {
                // should be UNC
                return self.from_slash(path);
            }
            return format!("{path}.");
        }
        let sep = self.separator();
        let rooted = self.is_sep(at(p, 0));
        let n = p.len();
        // lazybuf: `buf` is only materialized (as in Go) when the output diverges from `p`.
        let mut out = LazyBuf {
            path: p,
            buf: None,
            w: 0,
        };
        let (mut r, mut dotdot) = (0usize, 0usize);
        if rooted {
            out.append(sep);
            r = 1;
            dotdot = 1;
        }
        while r < n {
            let c = at(p, r);
            if self.is_sep(c) || (c == b'.' && (r + 1 == n || self.is_sep(at(p, r + 1)))) {
                // empty path element, or a `.` element
                r += 1;
            } else if c == b'.' && at(p, r + 1) == b'.' && (r + 2 == n || self.is_sep(at(p, r + 2)))
            {
                r += 2;
                if out.w > dotdot {
                    out.w -= 1;
                    while out.w > dotdot && !self.is_sep(out.index(out.w)) {
                        out.w -= 1;
                    }
                } else if !rooted {
                    if out.w > 0 {
                        out.append(sep);
                    }
                    out.append(b'.');
                    out.append(b'.');
                    dotdot = out.w;
                }
            } else {
                if (rooted && out.w != 1) || (!rooted && out.w != 0) {
                    out.append(sep);
                }
                while r < n && !self.is_sep(at(p, r)) {
                    out.append(at(p, r));
                    r += 1;
                }
            }
        }
        if out.w == 0 {
            out.append(b'.');
        }
        let mut prefix: Vec<u8> = Vec::new();
        if self == Windows && vol_len == 0 {
            // postClean: avoid creating absolute paths (`a/../c:` -> `.\c:`, `\??\`).
            // Go looks at the whole buffer, including bytes past `w` left by earlier writes.
            if let Some(buf) = &out.buf {
                let colon_first = buf
                    .iter()
                    .take_while(|&&c| !self.is_sep(c))
                    .any(|&c| c == b':');
                if colon_first {
                    prefix = vec![b'.', sep];
                } else if buf.len() >= 3
                    && self.is_sep(at(buf, 0))
                    && at(buf, 1) == b'?'
                    && at(buf, 2) == b'?'
                {
                    prefix = vec![sep, b'.'];
                }
            }
        }
        let mut res = sub(original, 0, vol_len).to_vec();
        res.extend_from_slice(&prefix);
        match &out.buf {
            None => res.extend_from_slice(sub(p, 0, out.w)),
            Some(b) => res.extend_from_slice(sub(b, 0, out.w)),
        }
        self.from_slash(&string(res))
    }

    /// `filepath.Join(elem...)`.
    pub fn join(self, elems: &[&str]) -> String {
        match self {
            Unix => match elems.iter().position(|e| !e.is_empty()) {
                Some(i) => self.clean(&elems.get(i..).unwrap_or_default().join("/")),
                None => String::new(),
            },
            Windows => {
                let mut b: Vec<u8> = Vec::new();
                let mut last: u8 = 0;
                for e in elems {
                    let mut e = e.as_bytes();
                    if b.is_empty() {
                    } else if self.is_sep(last) {
                        while !e.is_empty() && self.is_sep(at(e, 0)) {
                            e = sub(e, 1, e.len());
                        }
                        if b.len() == 1
                            && e.starts_with(b"??")
                            && (e.len() == 2 || self.is_sep(at(e, 2)))
                        {
                            b.extend_from_slice(br".\");
                        }
                    } else if last == b':' {
                    } else {
                        b.push(b'\\');
                        last = b'\\';
                    }
                    if !e.is_empty() {
                        b.extend_from_slice(e);
                        last = at(e, e.len() - 1);
                    }
                }
                if b.is_empty() {
                    return String::new();
                }
                self.clean(&string(b))
            }
        }
    }

    /// `filepath.Split`: (dir with its trailing separator, file).
    pub fn split(self, path: &str) -> (String, String) {
        let p = path.as_bytes();
        let vol = self.volume_name_len_bytes(p);
        let mut i = p.len();
        while i > vol && !self.is_sep(at(p, i - 1)) {
            i -= 1;
        }
        (
            string(sub(p, 0, i).to_vec()),
            string(sub(p, i, p.len()).to_vec()),
        )
    }

    /// `filepath.Ext`.
    pub fn ext(self, path: &str) -> String {
        let p = path.as_bytes();
        let mut i = p.len();
        while i > 0 && !self.is_sep(at(p, i - 1)) {
            if at(p, i - 1) == b'.' {
                return string(sub(p, i - 1, p.len()).to_vec());
            }
            i -= 1;
        }
        String::new()
    }

    /// `filepath.Base`.
    pub fn base(self, path: &str) -> String {
        if path.is_empty() {
            return ".".to_string();
        }
        let mut p = path.as_bytes();
        while !p.is_empty() && self.is_sep(at(p, p.len() - 1)) {
            p = sub(p, 0, p.len() - 1);
        }
        let vol = self.volume_name_len_bytes(p);
        p = sub(p, vol, p.len());
        let mut i = p.len();
        while i > 0 && !self.is_sep(at(p, i - 1)) {
            i -= 1;
        }
        p = sub(p, i, p.len());
        if p.is_empty() {
            return (self.separator() as char).to_string();
        }
        string(p.to_vec())
    }

    /// `filepath.Dir`.
    pub fn dir(self, path: &str) -> String {
        let p = path.as_bytes();
        let vol_len = self.volume_name_len_bytes(p);
        let vol = self.from_slash(&string(sub(p, 0, vol_len).to_vec()));
        let mut i = p.len();
        while i > vol_len && !self.is_sep(at(p, i - 1)) {
            i -= 1;
        }
        let dir = self.clean(&string(sub(p, vol_len, i).to_vec()));
        if dir == "." && vol.len() > 2 {
            // must be UNC
            return vol;
        }
        format!("{vol}{dir}")
    }

    /// `filepathlite.localize` (what `os.DirFS` and `filepath.Localize` apply to a name that
    /// passed `fs.ValidPath`): `None` where Go refuses it. Unix: a NUL byte. Windows: `:`,
    /// `\`, NUL, or an element naming a DOS device (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`,
    /// `LPT1`-`LPT9`, `CONIN$`, `CONOUT$`, any case). Where Go asks `RtlIsDosDeviceName_U`
    /// (the device name followed by `.`, `:` or spaces) this assumes Windows' answer is yes,
    /// which it is for such names.
    pub fn localize(self, path: &str) -> Option<String> {
        match self {
            Unix => (!path.contains('\0')).then(|| path.to_string()),
            Windows => {
                if path.contains([':', '\\', '\0']) {
                    return None;
                }
                if path.split('/').any(is_reserved_name) {
                    return None;
                }
                Some(path.replace('/', "\\"))
            }
        }
    }

    /// `filepath.SplitList`.
    pub fn split_list(self, path: &str) -> Vec<String> {
        if path.is_empty() {
            return Vec::new();
        }
        match self {
            Unix => path.split(':').map(str::to_string).collect(),
            Windows => {
                let p = path.as_bytes();
                let mut list = Vec::new();
                let (mut start, mut quo) = (0usize, false);
                for (i, &c) in p.iter().enumerate() {
                    if c == b'"' {
                        quo = !quo;
                    } else if c == b';' && !quo {
                        list.push(string(sub(p, start, i).to_vec()));
                        start = i + 1;
                    }
                }
                list.push(string(sub(p, start, p.len()).to_vec()));
                list.into_iter().map(|s| s.replace('"', "")).collect()
            }
        }
    }
}

/// `isReservedName` (windows) without the `RtlIsDosDeviceName_U` call (see
/// [`Rules::localize`]).
fn is_reserved_name(name: &str) -> bool {
    let b = name.as_bytes();
    let mut end = b.len();
    if let Some(i) = b.iter().position(|&c| c == b':' || c == b'.') {
        end = i;
    }
    let mut base = b.get(..end).unwrap_or_default();
    while let [rest @ .., b' '] = base {
        base = rest;
    }
    is_reserved_base_name(base)
}

/// `isReservedBaseName` (windows).
fn is_reserved_base_name(name: &[u8]) -> bool {
    let up: Vec<u8> = name.iter().map(|c| c.to_ascii_uppercase()).collect();
    if up.len() == 3 && matches!(up.as_slice(), b"CON" | b"PRN" | b"AUX" | b"NUL") {
        return true;
    }
    if up.len() >= 4 && matches!(up.get(..3), Some(b"COM") | Some(b"LPT")) {
        let rest = up.get(3..).unwrap_or_default();
        if rest.len() == 1 && rest.first().is_some_and(|c| (b'1'..=b'9').contains(c)) {
            return true;
        }
        // superscript 1, 2, 3 (U+00B9, U+00B2, U+00B3) in UTF-8
        return matches!(rest, [0xc2, 0xb2] | [0xc2, 0xb3] | [0xc2, 0xb9]);
    }
    up.as_slice() == b"CONIN$" || up.as_slice() == b"CONOUT$"
}

struct LazyBuf<'a> {
    path: &'a [u8],
    buf: Option<Vec<u8>>,
    w: usize,
}

impl LazyBuf<'_> {
    fn index(&self, i: usize) -> u8 {
        match &self.buf {
            Some(b) => at(b, i),
            None => at(self.path, i),
        }
    }

    fn append(&mut self, c: u8) {
        if self.buf.is_none() {
            if self.w < self.path.len() && at(self.path, self.w) == c {
                self.w += 1;
                return;
            }
            let mut b = vec![0u8; self.path.len()];
            if let (Some(dst), Some(src)) = (b.get_mut(..self.w), self.path.get(..self.w)) {
                dst.copy_from_slice(src);
            }
            self.buf = Some(b);
        }
        if let Some(b) = &mut self.buf {
            if self.w >= b.len() {
                b.resize(self.w + 1, 0);
            }
            if let Some(slot) = b.get_mut(self.w) {
                *slot = c;
            }
        }
        self.w += 1;
    }
}

/// `filepath.Clean` of the running OS.
pub fn clean(path: &str) -> String {
    NATIVE.clean(path)
}

/// `filepath.Join` of the running OS.
pub fn join(elems: &[&str]) -> String {
    NATIVE.join(elems)
}

/// `filepath.Dir` of the running OS.
pub fn dir(path: &str) -> String {
    NATIVE.dir(path)
}

/// `filepath.Base` of the running OS.
pub fn base(path: &str) -> String {
    NATIVE.base(path)
}

/// `filepath.Ext` of the running OS.
pub fn ext(path: &str) -> String {
    NATIVE.ext(path)
}

/// `filepath.IsAbs` of the running OS.
pub fn is_abs(path: &str) -> bool {
    NATIVE.is_abs(path)
}

/// `filepath.SplitList` of the running OS.
pub fn split_list(path: &str) -> Vec<String> {
    NATIVE.split_list(path)
}

/// Why [`getwd`] or [`abs`] failed: Go's error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsError {
    /// Go returns an error with this text.
    Go(String),
}

/// The bytes of an OS string as Go holds them (Unix: the bytes; windows: UTF-8 of the UTF-16
/// value, an unpaired surrogate as U+FFFD, as `syscall.UTF16ToString`).
fn os_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        s.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        s.to_string_lossy().into_owned().into_bytes()
    }
}

fn errno_of(e: &std::io::Error) -> String {
    crate::errno::io_errno_text(e).unwrap_or_else(|| e.to_string())
}

/// `os.Getwd` of the running OS, as Go's bytes (the directory need not be UTF-8): on Unix
/// `$PWD` when it is absolute and names the current directory (same device and inode), else
/// `getcwd` (`stat .: ...` and `getwd: ...` are Go's error texts); on windows
/// `GetCurrentDirectoryW`.
pub fn getwd() -> Result<Vec<u8>, OsError> {
    #[cfg(unix)]
    {
        let dot = match std::fs::metadata(".") {
            Ok(m) => m,
            Err(e) => {
                return Err(OsError::Go(crate::oserror::path_error_text(
                    "stat",
                    ".",
                    &errno_of(&e),
                )));
            }
        };
        if let Some(pwd) = std::env::var_os("PWD") {
            use std::os::unix::fs::MetadataExt;
            let b = os_bytes(&pwd);
            if b.first() == Some(&b'/')
                && let Ok(d) = std::fs::metadata(&pwd)
                && dot.dev() == d.dev()
                && dot.ino() == d.ino()
            {
                return Ok(b);
            }
        }
    }
    match std::env::current_dir() {
        Ok(cwd) => Ok(os_bytes(cwd.as_os_str())),
        Err(e) => Err(OsError::Go(crate::oserror::syscall_error_text(
            "getwd",
            &errno_of(&e),
        ))),
    }
}

/// `filepath.Abs` of the running OS on Go's bytes. Unix: `Clean` of an absolute path, else
/// `Join(Getwd(), path)`. Windows: `Clean(syscall.FullPath(path))` (`GetFullPathNameW`),
/// `""` as `"."`; its error is the Errno text alone, as Go returns it.
pub fn abs(path: &[u8]) -> Result<Vec<u8>, OsError> {
    if NATIVE == Unix {
        // Unix path rules look only at `/` and `.`: the bytes as lossless Latin-1 text.
        let text: String = path.iter().map(|&b| char::from(b)).collect();
        let latin1 = |s: String| -> Vec<u8> { s.chars().map(|c| c as u32 as u8).collect() };
        if Unix.is_abs(&text) {
            return Ok(latin1(Unix.clean(&text)));
        }
        let wd: String = getwd()?.iter().map(|&b| char::from(b)).collect();
        return Ok(latin1(Unix.join(&[&wd, &text])));
    }
    let path = String::from_utf8_lossy(path).into_owned();
    let path = if path.is_empty() {
        ".".to_string()
    } else {
        path
    };
    #[cfg(windows)]
    {
        match crate::winapi::full_path(&path) {
            Ok(full) => Ok(Windows.clean(&full).into_bytes()),
            Err(n) => Err(OsError::Go(
                crate::errno::errno_text(n).unwrap_or_else(|| format!("errno {n}")),
            )),
        }
    }
    #[cfg(not(windows))]
    {
        // Windows rules off windows (tests): std's absolute path, as GetFullPathNameW.
        match std::path::absolute(&path) {
            Ok(full) => Ok(Windows.clean(&full.to_string_lossy()).into_bytes()),
            Err(e) => Err(OsError::Go(errno_of(&e))),
        }
    }
}

#[cfg(test)]
mod w11_tests {
    #[cfg(unix)]
    #[test]
    fn abs_and_getwd_keep_go_bytes() {
        // filepath.Abs of an absolute path that is not UTF-8: Clean on the bytes.
        assert_eq!(
            super::abs(b"/a/\xff/../b\xfe/./c").ok(),
            Some(b"/a/b\xfe/c".to_vec())
        );
        // A relative path joins os.Getwd (bytes as well).
        let wd = super::getwd().unwrap_or_default();
        let mut want = wd.clone();
        want.extend_from_slice(b"/x\xff");
        assert_eq!(super::abs(b"x\xff").ok(), Some(want));
    }

    #[test]
    fn errno_texts_are_total() {
        // Every errno has a Go text (`errno N` past the table), so PathError texts never fail.
        assert!(crate::errno::errno_text(123_456).is_some());
        let e = std::io::Error::other("custom");
        assert_eq!(
            crate::oserror::path_error("open", "p", &e, &[])
                .ok()
                .as_deref(),
            Some("open p: custom")
        );
        let nul = std::io::Error::from(std::io::ErrorKind::InvalidInput);
        assert_eq!(
            crate::errno::io_errno_text(&nul).as_deref(),
            crate::errno::errno_text(crate::errno::consts::EINVAL).as_deref()
        );
    }
}
