//! Go 1.27.3's certificate policy validation (`policiesValid` in `crypto/x509/verify.go`,
//! RFC 9618's policy graph) with Go's default `VerifyOptions` (no user policies, no
//! inhibit/require flags): whether a candidate chain is valid for policies.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::x509::Certificate;

/// `anyPolicy` (2.5.29.32.0), as OID content octets.
const ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x20, 0x00];

struct Node {
    valid: Vec<u8>,
    expected: Vec<Vec<u8>>,
    parents: BTreeSet<usize>,
    children: BTreeSet<usize>,
}

/// `policyGraph`: nodes in an arena, strata by depth (policy OID -> node).
struct Graph {
    nodes: Vec<Node>,
    strata: Vec<BTreeMap<Vec<u8>, usize>>,
    parent_index: BTreeMap<Vec<u8>, Vec<usize>>,
    depth: usize,
}

impl Graph {
    fn new() -> Graph {
        let root = Node {
            valid: ANY_POLICY.to_vec(),
            expected: vec![ANY_POLICY.to_vec()],
            parents: BTreeSet::new(),
            children: BTreeSet::new(),
        };
        let mut s = BTreeMap::new();
        s.insert(ANY_POLICY.to_vec(), 0);
        Graph {
            nodes: vec![root],
            strata: vec![s],
            parent_index: BTreeMap::new(),
            depth: 0,
        }
    }

    fn new_node(&mut self, valid: Vec<u8>, parents: &[usize]) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node {
            expected: vec![valid.clone()],
            valid,
            parents: parents.iter().copied().collect(),
            children: BTreeSet::new(),
        });
        for &p in parents {
            if let Some(n) = self.nodes.get_mut(p) {
                n.children.insert(id);
            }
        }
        id
    }

    fn insert(&mut self, id: usize) {
        let key = self
            .nodes
            .get(id)
            .map(|n| n.valid.clone())
            .unwrap_or_default();
        if let Some(s) = self.strata.get_mut(self.depth) {
            s.insert(key, id);
        }
    }

    fn parents_with_expected(&self, e: &[u8]) -> Vec<usize> {
        if self.depth == 0 {
            return Vec::new();
        }
        self.parent_index.get(e).cloned().unwrap_or_default()
    }

    fn parent_with_any_policy(&self) -> Option<usize> {
        if self.depth == 0 {
            return None;
        }
        self.strata.get(self.depth - 1)?.get(ANY_POLICY).copied()
    }

    fn parents(&self) -> Vec<usize> {
        if self.depth == 0 {
            return Vec::new();
        }
        self.strata
            .get(self.depth - 1)
            .map(|s| s.values().copied().collect())
            .unwrap_or_default()
    }

    fn leaf_with_policy(&self, p: &[u8]) -> Option<usize> {
        self.strata.get(self.depth)?.get(p).copied()
    }

    fn delete_leaf(&mut self, p: &[u8]) {
        let Some(id) = self.leaf_with_policy(p) else {
            return;
        };
        let (parents, children) = match self.nodes.get(id) {
            Some(n) => (n.parents.clone(), n.children.clone()),
            None => return,
        };
        for q in parents {
            if let Some(n) = self.nodes.get_mut(q) {
                n.children.remove(&id);
            }
        }
        for c in children {
            if let Some(n) = self.nodes.get_mut(c) {
                n.parents.remove(&id);
            }
        }
        if let Some(s) = self.strata.get_mut(self.depth) {
            s.remove(p);
        }
    }

    fn valid_policy_nodes(&self) -> Vec<usize> {
        let mut out = Vec::new();
        for i in (0..=self.depth).rev() {
            for &id in self.strata.get(i).map(|s| s.values()).into_iter().flatten() {
                let Some(n) = self.nodes.get(id) else {
                    continue;
                };
                if n.valid == ANY_POLICY {
                    continue;
                }
                if n.parents.len() == 1
                    && n.parents
                        .iter()
                        .all(|&p| self.nodes.get(p).is_some_and(|p| p.valid == ANY_POLICY))
                {
                    out.push(id);
                }
            }
        }
        out
    }

    fn prune(&mut self) {
        for i in (1..self.depth).rev() {
            let ids: Vec<usize> = self
                .strata
                .get(i)
                .map(|s| s.values().copied().collect())
                .unwrap_or_default();
            for id in ids {
                let (childless, parents, key) = match self.nodes.get(id) {
                    Some(n) => (n.children.is_empty(), n.parents.clone(), n.valid.clone()),
                    None => continue,
                };
                if childless {
                    for p in parents {
                        if let Some(n) = self.nodes.get_mut(p) {
                            n.children.remove(&id);
                        }
                    }
                    if let Some(s) = self.strata.get_mut(i) {
                        s.remove(&key);
                    }
                }
            }
        }
    }

    fn incr_depth(&mut self) {
        let mut idx: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
        for &id in self
            .strata
            .get(self.depth)
            .map(|s| s.values())
            .into_iter()
            .flatten()
        {
            for e in self
                .nodes
                .get(id)
                .map(|n| n.expected.as_slice())
                .unwrap_or_default()
            {
                idx.entry(e.clone()).or_default().push(id);
            }
        }
        self.parent_index = idx;
        self.depth += 1;
        self.strata.push(BTreeMap::new());
    }
}

/// `policiesValid(chain, VerifyOptions{})`.
pub(crate) fn policies_valid(chain: &[Arc<Certificate>]) -> bool {
    if chain.len() == 1 {
        return true;
    }
    let n = chain.len() - 1;
    let mut pg = Some(Graph::new());
    let (mut inhibit_any, mut explicit, mut mapping) = (n + 1, n + 1, n + 1);
    for i in (0..n).rev() {
        let Some(cert) = chain.get(i) else { continue };
        let self_signed = cert.raw_issuer == cert.raw_subject;
        if cert.policies.is_empty() {
            pg = None;
        }
        if explicit == 0 && pg.is_none() {
            return false;
        }
        if let Some(g) = pg.as_mut() {
            g.incr_depth();
            let mut has_any = false;
            for policy in &cert.policies {
                if policy.as_slice() == ANY_POLICY {
                    has_any = true;
                    continue;
                }
                let mut parents = g.parents_with_expected(policy);
                if parents.is_empty()
                    && let Some(a) = g.parent_with_any_policy()
                {
                    parents = vec![a];
                }
                if !parents.is_empty() {
                    let id = g.new_node(policy.clone(), &parents);
                    g.insert(id);
                }
            }
            if has_any && (inhibit_any > 0 || (n - i < n && self_signed)) {
                let mut missing: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
                for p in g.parents() {
                    let expected = g
                        .nodes
                        .get(p)
                        .map(|x| x.expected.clone())
                        .unwrap_or_default();
                    for e in expected {
                        if g.leaf_with_policy(&e).is_none() {
                            missing.entry(e).or_default().push(p);
                        }
                    }
                }
                for (oid, parents) in missing {
                    let id = g.new_node(oid, &parents);
                    g.insert(id);
                }
            }
            g.prune();
            if i != 0 && !cert.policy_mappings.is_empty() {
                let mut mappings: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
                for (issuer, subject) in &cert.policy_mappings {
                    if mapping > 0 {
                        if issuer.as_slice() == ANY_POLICY || subject.as_slice() == ANY_POLICY {
                            return false;
                        }
                        mappings
                            .entry(issuer.clone())
                            .or_default()
                            .push(subject.clone());
                    } else {
                        g.delete_leaf(issuer);
                    }
                }
                g.prune();
                for (issuer, subjects) in mappings {
                    if let Some(m) = g.leaf_with_policy(&issuer) {
                        if let Some(node) = g.nodes.get_mut(m) {
                            node.expected = subjects;
                        }
                    } else if let Some(m) = g.leaf_with_policy(ANY_POLICY) {
                        let id = g.new_node(issuer, &[m]);
                        if let Some(node) = g.nodes.get_mut(id) {
                            node.expected = subjects;
                        }
                        g.insert(id);
                    }
                }
            }
        }
        if i != 0 {
            if !self_signed {
                explicit = explicit.saturating_sub(1);
                mapping = mapping.saturating_sub(1);
                inhibit_any = inhibit_any.saturating_sub(1);
            }
            let lower = |cur: &mut usize, v: Option<i64>| {
                if let Some(v) = v
                    && v >= 0
                    && (v as u64) < *cur as u64
                {
                    *cur = v as usize;
                }
            };
            lower(&mut explicit, cert.require_explicit_policy);
            lower(&mut mapping, cert.inhibit_policy_mapping);
            lower(&mut inhibit_any, cert.inhibit_any_policy);
        }
    }
    explicit = explicit.saturating_sub(1);
    if chain
        .first()
        .is_some_and(|c| c.require_explicit_policy == Some(0))
    {
        explicit = 0;
    }
    let mut valid: Vec<Vec<u8>> = Vec::new();
    if let Some(g) = &pg {
        for id in g.valid_policy_nodes() {
            if let Some(n) = g.nodes.get(id) {
                valid.push(n.valid.clone());
            }
        }
        if g.leaf_with_policy(ANY_POLICY).is_some() {
            valid.push(ANY_POLICY.to_vec());
        }
    }
    // The user policy set is {anyPolicy}: the user-constrained set is the authority one.
    !(explicit == 0 && valid.is_empty())
}
