// Copyright 2020 Sigma Prime Pty Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

//! This implements a time-based LRU cache for checking gossipsub message duplicates.

use std::{
    collections::{
        hash_map::{
            self,
            Entry::{Occupied, Vacant},
        },
        VecDeque,
    },
    time::Duration,
};

use fnv::FnvHashMap;
use web_time::Instant;

struct ExpiringElement<Element> {
    /// The element that expires
    element: Element,
    /// The expire time.
    expires: Instant,
}

pub(crate) struct TimeCache<Key, Value> {
    /// Mapping a key to its value together with its latest expire time (can be updated through
    /// reinserts).
    map: FnvHashMap<Key, ExpiringElement<Value>>,
    /// An ordered list of keys by expires time.
    list: VecDeque<ExpiringElement<Key>>,
    /// The time elements remain in the cache.
    ttl: Duration,
}

pub(crate) struct OccupiedEntry<'a, K, V> {
    entry: hash_map::OccupiedEntry<'a, K, ExpiringElement<V>>,
}

impl<'a, K, V> OccupiedEntry<'a, K, V>
where
    K: Eq + std::hash::Hash + Clone,
{
    pub(crate) fn into_mut(self) -> &'a mut V {
        &mut self.entry.into_mut().element
    }
}

pub(crate) struct VacantEntry<'a, K, V> {
    expiration: Instant,
    entry: hash_map::VacantEntry<'a, K, ExpiringElement<V>>,
    list: &'a mut VecDeque<ExpiringElement<K>>,
}

impl<'a, K, V> VacantEntry<'a, K, V>
where
    K: Eq + std::hash::Hash + Clone,
{
    pub(crate) fn insert(self, value: V) -> &'a mut V {
        self.list.push_back(ExpiringElement {
            element: self.entry.key().clone(),
            expires: self.expiration,
        });
        &mut self
            .entry
            .insert(ExpiringElement {
                element: value,
                expires: self.expiration,
            })
            .element
    }
}

pub(crate) enum Entry<'a, K: 'a, V: 'a> {
    Occupied(OccupiedEntry<'a, K, V>),
    Vacant(VacantEntry<'a, K, V>),
}

impl<'a, K: 'a, V: 'a> Entry<'a, K, V>
where
    K: Eq + std::hash::Hash + Clone,
{
    pub(crate) fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        match self {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(V::default()),
        }
    }
}

impl<Key, Value> TimeCache<Key, Value>
where
    Key: Eq + std::hash::Hash + Clone,
{
    pub(crate) fn new(ttl: Duration) -> Self {
        TimeCache {
            map: FnvHashMap::default(),
            list: VecDeque::new(),
            ttl,
        }
    }

    fn remove_expired_keys(&mut self, now: Instant) {
        while let Some(element) = self.list.pop_front() {
            if element.expires > now {
                self.list.push_front(element);
                break;
            }
            if let Occupied(entry) = self.map.entry(element.element.clone()) {
                if entry.get().expires <= now {
                    entry.remove();
                }
            }
        }
    }

    pub(crate) fn entry(&mut self, key: Key) -> Entry<'_, Key, Value> {
        let now = Instant::now();
        self.remove_expired_keys(now);
        match self.map.entry(key) {
            Occupied(entry) => Entry::Occupied(OccupiedEntry { entry }),
            Vacant(entry) => {
                let expiration = now.checked_add(self.ttl).unwrap_or_else(|| {
                    tracing::error!("invalid time cache ttl");
                    now
                });
                Entry::Vacant(VacantEntry {
                    expiration,
                    entry,
                    list: &mut self.list,
                })
            }
        }
    }

    /// Empties the entire cache.
    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.map.clear();
        self.list.clear();
    }

    pub(crate) fn contains_key(&self, key: &Key) -> bool {
        self.map.contains_key(key)
    }

    /// HK: removes one key and returns `true` when it was present. An absent key changes
    /// nothing.
    ///
    /// The key's place in the list of expire times stays until its time comes. By then the key
    /// is either absent, or present again with an expire time of its own, which
    /// `remove_expired_keys` keeps.
    pub(crate) fn remove(&mut self, key: &Key) -> bool {
        self.map.remove(key).is_some()
    }
}

pub(crate) struct DuplicateCache<Key>(TimeCache<Key, ()>);

impl<Key> DuplicateCache<Key>
where
    Key: Eq + std::hash::Hash + Clone,
{
    pub(crate) fn new(ttl: Duration) -> Self {
        Self(TimeCache::new(ttl))
    }

    // Inserts new elements and removes any expired elements.
    //
    // If the key was not present this returns `true`. If the value was already present this
    // returns `false`.
    pub(crate) fn insert(&mut self, key: Key) -> bool {
        if let Entry::Vacant(entry) = self.0.entry(key) {
            entry.insert(());
            true
        } else {
            false
        }
    }

    pub(crate) fn contains(&self, key: &Key) -> bool {
        self.0.contains_key(key)
    }

    /// HK: releases one key, so that a later `insert` of it returns `true` and holds it for a
    /// whole time to live from that moment. Returns `true` when the key was present; an absent
    /// key changes nothing.
    pub(crate) fn remove(&mut self, key: &Key) -> bool {
        self.0.remove(key)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn cache_added_entries_exist() {
        let mut cache = DuplicateCache::new(Duration::from_secs(10));

        cache.insert("t");
        cache.insert("e");

        // Should report that 't' and 't' already exists
        assert!(!cache.insert("t"));
        assert!(!cache.insert("e"));
    }

    #[test]
    fn cache_entries_expire() {
        let mut cache = DuplicateCache::new(Duration::from_millis(100));

        cache.insert("t");
        assert!(!cache.insert("t"));
        cache.insert("e");
        // assert!(!cache.insert("t"));
        assert!(!cache.insert("e"));
        // sleep until cache expiry
        std::thread::sleep(Duration::from_millis(101));
        // add another element to clear previous cache
        cache.insert("s");

        // should be removed from the cache
        assert!(cache.insert("t"));
    }

    // HK: a key can be released from the cache.

    #[test]
    fn a_removed_key_is_new_again() {
        let mut cache = DuplicateCache::new(Duration::from_secs(60));

        assert!(cache.insert("t"));
        assert!(!cache.insert("t"));

        assert!(cache.remove(&"t"));
        assert!(!cache.contains(&"t"));

        // The key is taken as new, once.
        assert!(cache.insert("t"));
        assert!(!cache.insert("t"));
        assert!(cache.contains(&"t"));
    }

    #[test]
    fn removing_an_absent_key_changes_nothing() {
        let mut cache = DuplicateCache::new(Duration::from_secs(60));
        assert!(cache.insert("t"));

        assert!(!cache.remove(&"e"));
        assert!(!cache.contains(&"e"));
        assert!(cache.contains(&"t"));
        assert!(!cache.insert("t"));

        // A key that was removed is absent as well.
        assert!(cache.remove(&"t"));
        assert!(!cache.remove(&"t"));
        assert!(cache.insert("e"));
    }

    #[test]
    fn a_key_inserted_again_after_its_removal_has_an_expire_time_of_its_own() {
        let mut cache = DuplicateCache::new(Duration::from_secs(60));

        assert!(cache.insert("t"));
        let first_expiry = cache
            .0
            .list
            .back()
            .expect("the key was inserted")
            .expires;
        assert!(cache.remove(&"t"));

        // The second insertion is later than the first by at least this pause.
        std::thread::sleep(Duration::from_millis(5));
        assert!(cache.insert("t"));
        let second_expiry = cache
            .0
            .list
            .back()
            .expect("the key was inserted again")
            .expires;
        assert!(second_expiry > first_expiry);

        // When the time of the first insertion comes, the key stays.
        cache.0.remove_expired_keys(first_expiry);
        assert!(cache.contains(&"t"));

        // When its own time comes, the key goes.
        cache.0.remove_expired_keys(second_expiry);
        assert!(!cache.contains(&"t"));
        assert!(cache.0.list.is_empty());
    }

    #[test]
    fn the_other_keys_expire_as_before_after_a_removal() {
        let mut cache = DuplicateCache::new(Duration::from_secs(60));

        assert!(cache.insert("t"));
        assert!(cache.insert("e"));
        let expiry = cache
            .0
            .list
            .back()
            .expect("two keys were inserted")
            .expires;

        assert!(cache.remove(&"t"));
        assert!(cache.contains(&"e"));

        cache.0.remove_expired_keys(expiry);
        assert!(!cache.contains(&"e"));
        assert!(!cache.contains(&"t"));
        assert!(cache.0.list.is_empty());
    }
}
