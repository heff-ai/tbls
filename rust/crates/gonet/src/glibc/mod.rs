//! glibc 2.39 name resolution as Go's cgo resolver reaches it through `getaddrinfo`,
//! reproduced in Rust without calling libc's resolver: the configuration files
//! ([`conf`]), the `files` and `dns` NSS modules ([`nss`]), the stub resolver ([`res`]),
//! `getaddrinfo` with RFC 3484 sorting ([`gai`]) and the netlink queries it makes
//! ([`netlink`]). [`text`] holds the C parsing primitives.

//!
//! Only Linux has glibc: off Linux only the configuration parsers are compiled.

pub mod conf;
#[cfg(target_os = "linux")]
pub mod gai;
#[cfg(target_os = "linux")]
pub mod modules;
#[cfg(target_os = "linux")]
pub mod netlink;
#[cfg(target_os = "linux")]
pub mod nss;
#[cfg(target_os = "linux")]
pub mod res;
pub mod text;
