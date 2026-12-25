//! Zero-Cliff Bounded Map Eviction & Two-Generation Map (`v1.66.0`).
//!
//! Clean Architecture: Core Domain Layer (`domain::bounded_map`).
//! Eliminates `HashMap::clear()` capacity-overflow amnesia cliffs across circuit breakers,
//! provider cleanliness stats, active CAPTCHA leases, DNS caches, and cursor trackers.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;

/// Evicts the lowest-priority (oldest) ~25% of entries in `O(N)` expected time using
/// `select_nth_unstable_by` whenever `map.len() >= max_entries`.
///
/// Preserves the freshest ~75% of entries so capacity bursts never trigger global amnesia.
/// Returns the number of evicted entries.
pub fn evict_oldest_by_key<K, V, T, F>(
    map: &mut HashMap<K, V>,
    max_entries: usize,
    mut order_fn: F,
) -> usize
where
    K: Clone + Eq + Hash,
    T: Ord,
    F: FnMut(&K, &V) -> T,
{
    if max_entries == 0 {
        let count = map.len();
        map.clear();
        return count;
    }
    if map.len() < max_entries {
        return 0;
    }
    let evict_count = (map.len().saturating_sub(max_entries))
        .saturating_add((max_entries / 4).max(1))
        .min(map.len());
    if evict_count >= map.len() {
        let count = map.len();
        map.clear();
        return count;
    }

    let mut ranked: Vec<(T, K)> = map
        .iter()
        .map(|(k, v)| (order_fn(k, v), k.clone()))
        .collect();
    let pivot = evict_count.saturating_sub(1);
    ranked.select_nth_unstable_by(pivot, |a, b| a.0.cmp(&b.0));

    let mut removed = 0usize;
    for (_, k) in ranked.into_iter().take(evict_count) {
        if map.remove(&k).is_some() {
            removed += 1;
        }
    }
    removed
}

/// Bounded 2-generation (`hot` + `warm`) hash map with `O(1)` generational rotation.
///
/// Active keys read or updated in `warm` are promoted to `hot`. When `hot` reaches
/// `half_cap`, `warm` is dropped and replaced by `hot` in `O(1)` pointer swap—preserving
/// all recently active keys without per-entry timestamps or stop-the-world `clear()` cliffs.
#[derive(Debug, Clone)]
pub struct GenerationalMap<K, V> {
    hot: HashMap<K, V>,
    warm: HashMap<K, V>,
    half_cap: usize,
}

impl<K: Eq + Hash, V> GenerationalMap<K, V> {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        let half_cap = (max_entries / 2).max(1);
        Self {
            hot: HashMap::with_capacity(half_cap.min(64)),
            warm: HashMap::new(),
            half_cap,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.hot.len().saturating_add(self.warm.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hot.is_empty() && self.warm.is_empty()
    }

    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.hot.get(key).or_else(|| self.warm.get(key))
    }

    fn rotate_if_hot_full(&mut self) {
        if self.hot.len() >= self.half_cap {
            let next_hot = HashMap::with_capacity(self.half_cap.min(64));
            self.warm = std::mem::replace(&mut self.hot, next_hot);
        }
    }

    /// Inserts or updates `key`, promoting from `warm` to `hot` on hit and rotating
    /// generations smoothly when `hot` reaches `half_cap`.
    pub fn get_mut_or_insert_with(&mut self, key: K, default_fn: impl FnOnce() -> V) -> &mut V {
        if self.hot.contains_key(&key) {
            return self.hot.entry(key).or_insert_with(default_fn);
        }
        if let Some(promoted) = self.warm.remove(&key) {
            self.rotate_if_hot_full();
            return self.hot.entry(key).or_insert(promoted);
        }
        self.rotate_if_hot_full();
        self.hot.entry(key).or_insert_with(default_fn)
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if let Some(existing) = self.hot.get_mut(&key) {
            return Some(std::mem::replace(existing, value));
        }
        let prev = self.warm.remove(&key);
        self.rotate_if_hot_full();
        self.hot.insert(key, value).or(prev)
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.hot.remove(key).or_else(|| self.warm.remove(key))
    }

    /// Explicit operator reset only (never invoked on capacity overflow).
    pub fn clear(&mut self) {
        self.hot.clear();
        self.warm.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evict_oldest_by_key_preserves_newest_75_percent() {
        let mut map: HashMap<u32, u64> = (0..100).map(|i| (i, u64::from(i) * 10)).collect();
        let evicted = evict_oldest_by_key(&mut map, 100, |_, ts| *ts);
        assert_eq!(evicted, 25);
        assert_eq!(map.len(), 75);
        assert!(!map.contains_key(&0));
        assert!(!map.contains_key(&24));
        assert!(map.contains_key(&25));
        assert!(map.contains_key(&99));
    }

    #[test]
    fn generational_map_promotes_active_keys_across_rotations() {
        let mut gmap = GenerationalMap::new(8); // half_cap = 4
        for i in 0..4 {
            gmap.insert(format!("k{i}"), i);
        }
        // Rotate hot -> warm by inserting k4, then touch k0 to promote it back to hot
        gmap.insert("k4".to_string(), 4);
        *gmap.get_mut_or_insert_with("k0".to_string(), || 0) += 100;
        for i in 5..8 {
            gmap.insert(format!("k{i}"), i);
        }
        // Trigger second rotation: unpromoted warm keys (k1..k3) drop, promoted k0 survives!
        gmap.insert("k8".to_string(), 8);
        assert_eq!(gmap.get("k0"), Some(&100));
        assert_eq!(gmap.get("k1"), None);
        assert!(gmap.len() <= 8);
    }
}
