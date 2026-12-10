//! Port of `version/version.go` and `cmd/version.go`.

/// `version.Name`.
pub const NAME: &str = "tbls";
/// `version.Version`.
pub const VERSION: &str = "1.97.1";

/// `tbls version`: `fmt.Println(version.Version)`.
pub fn version(stdout: &mut String) {
    stdout.push_str(VERSION);
    stdout.push('\n');
}
