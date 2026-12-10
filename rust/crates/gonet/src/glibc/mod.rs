//! glibc 2.39 name resolution as Go's cgo resolver reaches it through `getaddrinfo`,
//! reproduced in Rust without calling libc's resolver: the configuration files
//! ([`conf`]), the `files` and `dns` NSS modules ([`nss`]), the stub resolver ([`res`]),
//! `getaddrinfo` with RFC 3484 sorting ([`gai`]) and the netlink queries it makes
//! ([`netlink`]). [`text`] holds the C parsing primitives.

pub mod conf;
pub mod gai;
pub mod modules;
pub mod netlink;
pub mod nss;
pub mod res;
pub mod text;
