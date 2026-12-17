//! idea: https://github.com/openacid/succinct
//! impl: https://github.com/MetaCubeX/mihomo/blob/Meta/component/trie/domain_set.go
//! I have no idea what's going on here, just copy the code from above link.

use super::trie::StringTrie;

static COMPLEX_WILDCARD: u8 = b'+';
static WILDCARD: u8 = b'*';
static DOMAIN_STEP: u8 = b'.';

#[derive(Default)]
pub struct DomainSet {
    leaves: Vec<u64>,
    label_bit_map: Vec<u64>,
    labels: Vec<u8>,
    ranks: Vec<i32>,
    selects: Vec<i32>,
}

impl DomainSet {
    #[cfg(test)]
    pub fn has(&self, key: &str) -> bool {
        self.find(key).is_some()
    }

    /// The rule that matches `key`.
    pub fn find(&self, key: &str) -> Option<String> {
        if self.labels.is_empty() {
            return None;
        }
        let key = key.as_bytes();
        // The set holds reversed domains.
        let key_at = |i: usize| key[key.len() - 1 - i].to_ascii_lowercase();

        // The reversed rule up to the current node.
        let mut path = Vec::with_capacity(key.len());
        let rule = |path: &[u8]| {
            let rule: Vec<u8> = path.iter().rev().copied().collect();
            String::from_utf8_lossy(&rule).into_owned()
        };

        // Branches still to try: a node, how much of the key led to it, and its
        // label with the length of the path before it.
        let mut pending = vec![(0, 0, None)];
        while let Some((node_id, matched, step)) = pending.pop() {
            if let Some((depth, label)) = step {
                path.truncate(depth);
                path.push(label);
            }
            if matched == key.len() {
                if get_bit(&self.leaves, node_id as isize) {
                    return Some(rule(&path));
                }
                continue;
            }
            // A node's labels follow the `1` that closes the previous node.
            let first = match node_id {
                0 => 0,
                id => {
                    select_ith_one(
                        &self.label_bit_map,
                        &self.ranks,
                        &self.selects,
                        id - 1,
                    ) + 1
                }
            };
            for bm_idx in first.. {
                if get_bit(&self.label_bit_map, bm_idx as isize) {
                    break;
                }
                let label = self.labels[bm_idx - node_id];
                let matched = if label == COMPLEX_WILDCARD {
                    path.push(label);
                    return Some(rule(&path));
                } else if label == WILDCARD && key_at(matched) != DOMAIN_STEP {
                    (matched..key.len())
                        .find(|i| key_at(*i) == DOMAIN_STEP)
                        .unwrap_or(key.len())
                } else if label == key_at(matched) {
                    matched + 1
                } else {
                    continue;
                };
                // Labels lead to the nodes after the root in order.
                let step = Some((path.len(), label));
                pending.push((bm_idx - node_id + 1, matched, step));
            }
        }
        None
    }

    #[cfg(test)]
    pub fn traverse<F>(&self, mut f: F)
    where
        F: FnMut(&String) -> bool,
    {
        self.keys(|x| f(&x.chars().rev().collect::<String>()));
    }
}

impl DomainSet {
    /// `None` when the parts do not describe a trie. `find` indexes by them
    /// without further checks.
    pub(crate) fn from_mrs_parts(
        leaves: Vec<u64>,
        label_bit_map: Vec<u64>,
        labels: Vec<u8>,
    ) -> Option<Self> {
        let mut set = Self {
            leaves,
            label_bit_map,
            labels,
            ranks: Vec::new(),
            selects: Vec::new(),
        };
        if !set.is_well_formed() {
            return None;
        }
        set.init();
        Some(set)
    }

    /// The bitmap lists the nodes breadth first, each as one `0` per label and
    /// a closing `1`. Every label leads to one node, plus the root. The last
    /// node is always a leaf, so both bitmaps have a fixed size.
    fn is_well_formed(&self) -> bool {
        if self.label_bit_map.is_empty() {
            return self.labels.is_empty();
        }
        let nodes = self.labels.len() + 1;
        let bits = self.labels.len() + nodes;
        if self.label_bit_map.len() != bits.div_ceil(64)
            || self.leaves.len() != nodes.div_ceil(64)
        {
            return false;
        }
        let (mut zeros, mut ones) = (0, 0);
        for i in 0..bits {
            if get_bit(&self.label_bit_map, i as isize) {
                ones += 1;
                // No label leads to the next node, so this must be the last.
                if zeros < ones {
                    break;
                }
            } else {
                zeros += 1;
            }
        }
        let total_ones: usize = self
            .label_bit_map
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum();
        ones == nodes && ones == total_ones
    }

    fn init(&mut self) {
        self.ranks.clear(); // Ensure clean state
        self.selects.clear();

        self.ranks.push(0);
        for i in 0..self.label_bit_map.len() {
            let n = self.label_bit_map[i].count_ones();
            // Ensure ranks has enough capacity or handle potential panic if
            // last() is called on empty vec
            let last_rank = self.ranks.last().copied().unwrap_or(0);
            self.ranks.push(last_rank + n as i32);
        }

        let mut n: u64 = 0; // a bit counting
        let total_bits = self.label_bit_map.len() * 64;

        for i in 0..total_bits {
            let word_index = i >> 6;
            let bit_index = i & 63;

            if word_index >= self.label_bit_map.len() {
                break;
            }

            let is_set = (self.label_bit_map[word_index] >> bit_index) & 1;
            if is_set == 1 {
                if n & 63 == 0 {
                    // Check if it's the start of a select block (every 64th '1'
                    // bit)
                    self.selects.push(i as i32);
                }
                n += 1;
            }
        }
    }

    #[cfg(test)]
    fn keys<F>(&self, mut f: F)
    where
        F: FnMut(&String) -> bool,
    {
        let mut current_key = vec![];

        fn traverse<F>(
            this: &DomainSet,
            current_key: &mut Vec<char>,
            node_id: isize,
            bm_idx: isize,
            f: &mut F,
        ) -> bool
        where
            F: FnMut(&String) -> bool,
        {
            if get_bit(&this.leaves, node_id) && !f(&current_key.iter().collect()) {
                return false;
            }

            let mut bm_idx = bm_idx;

            loop {
                if get_bit(&this.label_bit_map, bm_idx) {
                    return true;
                }

                let next_label = this.labels[(bm_idx - node_id) as usize];
                current_key.push(next_label as char);
                let next_node_id = (bm_idx - node_id) as usize + 1;
                let next_bm_idx = select_ith_one(
                    &this.label_bit_map,
                    &this.ranks,
                    &this.selects,
                    next_node_id - 1,
                ) + 1;

                if !traverse(
                    this,
                    current_key,
                    next_node_id as isize,
                    next_bm_idx as isize,
                    f,
                ) {
                    return false;
                }

                current_key.pop();

                bm_idx += 1;
            }
        }

        traverse(self, &mut current_key, 0, 0, &mut f);
    }
}

struct QElt {
    s: usize,
    e: usize,
    col: usize,
}

/// Convert a `StringTrie` to a `DomainSet`.
/// TODO: support loading from a binary file.
/// e.g. the so called 'mrs' file in the MiHoMo project.
impl<T> From<StringTrie<T>> for DomainSet {
    fn from(value: StringTrie<T>) -> Self {
        let mut keys = vec![];
        value.traverse(|key, _| {
            keys.push(key.chars().rev().collect::<String>());
            true
        });
        keys.sort();

        let mut rv = DomainSet::default();
        if keys.is_empty() {
            return rv;
        }

        let mut l_idx = 0;

        let mut queue = vec![QElt {
            s: 0,
            e: keys.len(),
            col: 0,
        }];

        let mut i = 0;
        loop {
            let elt = &mut queue[i];
            if elt.col == keys[elt.s].len() {
                elt.s += 1;
                set_bit(&mut rv.leaves, i, true);
            }

            let mut j = elt.s;
            let e = elt.e;
            let col = elt.col;
            while j < e {
                let frm = j;
                while j < e && keys[j].chars().nth(col) == keys[frm].chars().nth(col)
                {
                    j += 1;
                }

                queue.push(QElt {
                    s: frm,
                    e: j,
                    col: col + 1,
                });
                // Safely handle potential None if keys[frm] is shorter than col
                if let Some(char_at_col) = keys[frm].chars().nth(col) {
                    rv.labels.push(char_at_col as u8);
                    set_bit(&mut rv.label_bit_map, l_idx, false);
                    l_idx += 1;
                }
            }

            set_bit(&mut rv.label_bit_map, l_idx, true);
            l_idx += 1;

            if i == queue.len() - 1 {
                break;
            }
            i += 1;
        }

        rv.init();

        rv
    }
}

fn get_bit(bm: &[u64], i: isize) -> bool {
    if bm.is_empty() {
        return false;
    }
    bm[(i >> 6) as usize] & (1 << (i & 63) as usize) != 0
}

fn set_bit(bm: &mut Vec<u64>, i: usize, v: bool) {
    while i >> 6 >= (bm.len()) {
        bm.push(0);
    }
    bm[i >> 6] |= (v as u64) << (i & 63);
}

fn select_ith_one(bm: &[u64], ranks: &[i32], selects: &[i32], i: usize) -> usize {
    let base = selects[i >> 6] & !63;
    let mut find_ith_one = i as isize - ranks[base as usize >> 6] as isize;
    for (i, w) in bm.iter().enumerate().skip(base as usize >> 6) {
        let mut bit_idx = 0;
        let mut w = *w;
        while w > 0 {
            find_ith_one -= (w & 1) as isize;
            if find_ith_one < 0 {
                return (i << 6) + bit_idx;
            }

            let t0 = (w & !1).trailing_zeros();
            w = w.unbounded_shr(t0);
            bit_idx += t0 as usize;
        }
    }

    unreachable!("invalid data");
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    #[test]
    fn test_domain_set_complex_wildcard() {
        let mut tree = super::StringTrie::new();
        let domains = vec![
            "baidu.com",
            "google.com",
            "www.google.com",
            "test.a.net",
            "test.a.oc",
            "mijia cloud",
            ".qq.com",
            "+.cn",
        ];

        for d in domains {
            tree.insert(d, Arc::new(true));
        }

        let mut key_src = vec![];
        tree.traverse(|key, _| {
            key_src.push(key.to_owned());
            true
        });
        key_src.sort();

        let set = super::DomainSet::from(tree);
        assert!(set.has("test.cn"));
        assert!(set.has("cn"));
        assert!(set.has("mijia cloud"));
        assert!(set.has("test.a.net"));
        assert!(set.has("www.qq.com"));
        assert!(set.has("google.com"));
        assert!(!set.has("qq.com"));
        assert!(!set.has("www.baidu.com"));

        test_dump(&key_src, &set);
    }

    #[test]
    fn empty_set_matches_nothing() {
        let set = super::DomainSet::from(super::StringTrie::<()>::new());
        assert!(!set.has("example.com"));
        assert!(!set.has(""));
    }

    #[test]
    fn mrs_parts_must_describe_a_trie() {
        let mut tree = super::StringTrie::new();
        for d in ["+.example.com", "*.test.org", "a.b.net"] {
            tree.insert(d, Arc::new(()));
        }
        let valid = super::DomainSet::from(tree);
        let parts = || {
            (
                valid.leaves.clone(),
                valid.label_bit_map.clone(),
                valid.labels.clone(),
            )
        };
        let build = |(l, b, s): (Vec<u64>, Vec<u64>, Vec<u8>)| {
            super::DomainSet::from_mrs_parts(l, b, s)
        };
        assert!(build(parts()).is_some_and(|s| s.has("www.example.com")));
        assert!(build((vec![], vec![], vec![])).is_some_and(|s| !s.has("a.com")));

        let mut truncated_labels = parts();
        truncated_labels.2.pop();
        assert!(build(truncated_labels).is_none());
        let mut truncated_bitmap = parts();
        truncated_bitmap.1.pop();
        assert!(build(truncated_bitmap).is_none());
        let mut padded_bitmap = parts();
        padded_bitmap.1.push(0);
        assert!(build(padded_bitmap).is_none());
        let mut all_zero = parts();
        all_zero.1.fill(0);
        assert!(build(all_zero).is_none());

        let mut no_leaves = parts();
        no_leaves.0.clear();
        assert!(build(no_leaves).is_none());

        // Every accepted bitmap of this size must be safe to search.
        let mut accepted = 0;
        for bits in 0..1 << 11 {
            for labels in [b"+.*a*", b"*.*.*", b"*****", b"aaaaa"] {
                let set = build((vec![bits], vec![bits], labels.to_vec()));
                accepted += set.is_some() as usize;
                for key in ["a", "a.a", "a.a.a.a", "..", ""] {
                    set.as_ref().map(|s| s.has(key));
                }
            }
        }
        assert!(accepted > 0);
    }

    /// What `rule` means, without a trie: `*` is one label, `+.` any number of
    /// labels and a leading dot at least one.
    fn rule_matches(rule: &str, host: &str) -> bool {
        let (min_extra, max_extra, rule) =
            if let Some(rule) = rule.strip_prefix("+.") {
                (0, usize::MAX, rule)
            } else if let Some(rule) = rule.strip_prefix('.') {
                (1, usize::MAX, rule)
            } else {
                (0, 0, rule)
            };
        let rule: Vec<_> = rule.split('.').collect();
        let host: Vec<_> = host.split('.').collect();
        host.len().checked_sub(rule.len()).is_some_and(|extra| {
            (min_extra..=max_extra).contains(&extra)
                && rule
                    .iter()
                    .zip(&host[extra..])
                    .all(|(rule, host)| *rule == "*" || rule == host)
        })
    }

    #[test]
    fn random_sets_match_like_their_rules() {
        use rand::{RngExt, SeedableRng, seq::IndexedRandom};

        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let labels = ["a", "b", "ab", "ba", "c", "*", "*"];
        for _ in 0..5000 {
            let mut name = |labels: &[&str], max: usize| {
                let len = rng.random_range(1..=max);
                let name: Vec<_> = (0..len)
                    .filter_map(|_| labels.choose(&mut rng))
                    .copied()
                    .collect();
                (name.join("."), rng.random_range(0..10))
            };
            let rules: Vec<_> = (0..4)
                .map(|_| match name(&labels, 3) {
                    (rule, 0) => format!("+.{rule}"),
                    (rule, 1) => format!(".{rule}"),
                    (rule, _) => rule,
                })
                .collect();
            let mut tree = super::StringTrie::new();
            for rule in &rules {
                tree.insert(rule, Arc::new(()));
            }
            let set = super::DomainSet::from(tree);
            for _ in 0..10 {
                let (host, _) = name(&labels[..5], 4);
                let expected = rules.iter().any(|rule| rule_matches(rule, &host));
                let found = set.find(&host);
                assert_eq!(found.is_some(), expected, "{rules:?} {host}");
                assert!(
                    found.iter().all(|rule| rule_matches(rule, &host)),
                    "{rules:?} {host} {found:?}"
                );
            }
        }
    }

    #[test]
    fn test_domain_set_wildcard() {
        let mut tree = super::StringTrie::new();
        let domains = vec![
            "*.*.*.baidu.com",
            "www.baidu.*",
            "stun.*.*",
            "*.*.qq.com",
            "test.*.baidu.com",
            "*.apple.com",
        ];

        for d in domains {
            tree.insert(d, Arc::new(true));
        }

        let mut key_src = vec![];
        tree.traverse(|key, _| {
            key_src.push(key.to_owned());
            true
        });
        key_src.sort();

        let set = super::DomainSet::from(tree);

        assert!(set.has("www.baidu.com"));
        assert!(set.has("test.test.baidu.com"));
        assert!(set.has("test.test.qq.com"));
        assert!(set.has("stun.ab.cd"));
        assert!(!set.has("test.baidu.com"));
        assert!(!set.has("www.google.com"));
        assert!(!set.has("a.www.google.com"));
        assert!(!set.has("test.qq.com"));
        assert!(!set.has("test.test.test.qq.com"));
        assert!(!set.has("test..baidu.com"));
        assert!(!set.has("www.baidu."));

        test_dump(&key_src, &set);
    }

    fn test_dump(data_src: &Vec<String>, set: &super::DomainSet) {
        let mut data_set = vec![];
        set.traverse(|key| {
            data_set.push(key.to_owned());
            true
        });
        data_set.sort();

        assert_eq!(data_src, &data_set);
    }
}
