//! Port of `dict/dict.go`.
//!
//! Go's `Dict` wraps a `sync.Map`; its observable behavior is a string -> string map whose
//! iteration order is random. Every tbls caller that iterates it either dumps it to a map
//! (`Dump`, sorted by `encoding/json`) or stores commutatively, so a sorted map is used here.

use std::collections::BTreeMap;

/// Translation dictionary (Go `dict.Dict`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dict {
    m: BTreeMap<String, String>,
}

impl Dict {
    /// Go `dict.New()`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Go `Lookup`: the stored value, or `k` itself when absent.
    pub fn lookup<'a>(&'a self, k: &'a str) -> &'a str {
        self.m.get(k).map(String::as_str).unwrap_or(k)
    }

    /// Go `Store`.
    pub fn store(&mut self, k: impl Into<String>, v: impl Into<String>) {
        self.m.insert(k.into(), v.into());
    }

    /// Go `Delete`.
    pub fn delete(&mut self, k: &str) {
        self.m.remove(k);
    }

    /// Go `Range` (sorted here; Go's order is random).
    pub fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.m.iter()
    }

    /// Go `Merge`: store every pair, overwriting.
    pub fn merge<K: Into<String>, V: Into<String>>(
        &mut self,
        input: impl IntoIterator<Item = (K, V)>,
    ) {
        for (k, v) in input {
            self.m.insert(k.into(), v.into());
        }
    }

    /// Go `MergeIfNotPresent`: store pairs whose key is absent.
    pub fn merge_if_not_present<K: Into<String>, V: Into<String>>(
        &mut self,
        input: impl IntoIterator<Item = (K, V)>,
    ) {
        for (k, v) in input {
            self.m.entry(k.into()).or_insert_with(|| v.into());
        }
    }

    /// Go `Dump`.
    pub fn dump(&self) -> BTreeMap<String, String> {
        self.m.clone()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.m.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.m.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(pairs: &[(&str, &str)]) -> Dict {
        let mut d = Dict::new();
        for (k, v) in pairs {
            d.store(*k, *v);
        }
        d
    }

    // Port of dict/dict_test.go TestDelete.
    #[test]
    fn test_delete() {
        for (input, want) in [
            (vec![("a", "1"), ("b", "1"), ("c", "1")], 2),
            (vec![("b", "1"), ("c", "1"), ("d", "1")], 3),
        ] {
            let mut a = from(&input);
            a.delete("a");
            assert_eq!(a.dump().len(), want);
        }
    }

    // Port of TestMerge.
    #[test]
    fn test_merge() {
        for (ain, bin, want) in [
            (vec![("a", "1")], vec![("b", "2")], 2),
            (vec![("a", "1"), ("b", "1")], vec![("b", "2")], 2),
            (
                vec![("a", "1"), ("b", "1"), ("c", "1")],
                vec![("b", "2")],
                3,
            ),
        ] {
            let mut a = from(&ain);
            let b = from(&bin);
            a.merge(b.dump());
            assert_eq!(a.dump().len(), want);
            assert_eq!(a.lookup("a"), "1");
            assert_eq!(a.lookup("b"), "2");
        }
    }

    // Port of TestMergeIfNotPresent.
    #[test]
    fn test_merge_if_not_present() {
        for (ain, bin, want) in [
            (vec![("a", "1"), ("b", "1")], vec![("b", "2")], 2),
            (
                vec![("a", "1"), ("b", "1"), ("c", "1")],
                vec![("b", "2")],
                3,
            ),
        ] {
            let mut a = from(&ain);
            let b = from(&bin);
            a.merge_if_not_present(b.dump());
            assert_eq!(a.dump().len(), want);
            assert_eq!(a.lookup("a"), "1");
            assert_eq!(a.lookup("b"), "1");
        }
    }

    #[test]
    fn lookup_absent_returns_key() {
        assert_eq!(Dict::new().lookup("Tables"), "Tables");
    }
}
