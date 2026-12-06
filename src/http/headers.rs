use std::borrow::Cow;
use std::fmt;

type HeaderEntry = (Cow<'static, str>, Cow<'static, str>);

/// Compact HTTP header map with a 1-entry inline fast path (48 bytes total, zero heap allocation
/// for empty or single-header requests/responses such as `Content-Type` or `Host`), transparently
/// spilling to a `Vec` for multi-header maps.
#[derive(Clone)]
pub struct HeaderMap {
    storage: HeaderStorage,
}

#[derive(Clone)]
enum HeaderStorage {
    Empty,
    One(HeaderEntry),
    Heap(Vec<HeaderEntry>),
}

impl Default for HeaderMap {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for HeaderMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl PartialEq for HeaderMap {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().zip(other.iter()).all(|(a, b)| a == b)
    }
}

impl Eq for HeaderMap {}

pub(crate) static EMPTY_HEADER_MAP: HeaderMap = HeaderMap::new();

impl HeaderMap {
    #[inline]
    pub const fn new() -> Self {
        Self {
            storage: HeaderStorage::Empty,
        }
    }

    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        if cap <= 1 {
            Self::new()
        } else {
            Self {
                storage: HeaderStorage::Heap(Vec::with_capacity(cap)),
            }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        match &self.storage {
            HeaderStorage::Empty => 0,
            HeaderStorage::One(_) => 1,
            HeaderStorage::Heap(v) => v.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&mut self) {
        match &mut self.storage {
            HeaderStorage::Empty => {}
            HeaderStorage::One(_) => self.storage = HeaderStorage::Empty,
            HeaderStorage::Heap(v) => v.clear(),
        }
    }

    #[inline]
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.append_cow(Cow::Owned(name.into()), Cow::Owned(value.into()));
    }

    #[inline]
    pub fn append_static(&mut self, name: &'static str, value: &'static str) {
        self.append_cow(Cow::Borrowed(name), Cow::Borrowed(value));
    }

    #[inline]
    pub(crate) fn append_cow(&mut self, name: Cow<'static, str>, value: Cow<'static, str>) {
        match &mut self.storage {
            HeaderStorage::Empty => {
                self.storage = HeaderStorage::One((name, value));
            }
            HeaderStorage::One(_) => {
                let prev = match std::mem::replace(&mut self.storage, HeaderStorage::Empty) {
                    HeaderStorage::One(p) => p,
                    _ => unreachable!(),
                };
                let mut v = Vec::with_capacity(4);
                v.push(prev);
                v.push((name, value));
                self.storage = HeaderStorage::Heap(v);
            }
            HeaderStorage::Heap(v) => v.push((name, value)),
        }
    }

    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.set_cow(Cow::Owned(name.into()), Cow::Owned(value.into()));
    }

    #[inline]
    pub fn set_static(&mut self, name: &'static str, value: &'static str) {
        self.set_cow(Cow::Borrowed(name), Cow::Borrowed(value));
    }

    pub(crate) fn set_cow(&mut self, name: Cow<'static, str>, value: Cow<'static, str>) {
        match &mut self.storage {
            HeaderStorage::Empty => {
                self.storage = HeaderStorage::One((name, value));
            }
            HeaderStorage::One((k, v)) => {
                if k.eq_ignore_ascii_case(&name) {
                    *v = value;
                } else {
                    self.append_cow(name, value);
                }
            }
            HeaderStorage::Heap(v) => {
                let mut replaced = false;
                v.retain_mut(|(k, val)| {
                    if k.eq_ignore_ascii_case(&name) {
                        if !replaced {
                            *val = value.clone();
                            replaced = true;
                            true
                        } else {
                            false
                        }
                    } else {
                        true
                    }
                });
                if !replaced {
                    v.push((name, value));
                }
            }
        }
    }

    pub fn remove(&mut self, name: &str) {
        match &mut self.storage {
            HeaderStorage::Empty => {}
            HeaderStorage::One((k, _)) => {
                if k.eq_ignore_ascii_case(name) {
                    self.storage = HeaderStorage::Empty;
                }
            }
            HeaderStorage::Heap(v) => v.retain(|(k, _)| !k.eq_ignore_ascii_case(name)),
        }
    }

    #[inline]
    pub fn get(&self, name: &str) -> Option<&str> {
        match &self.storage {
            HeaderStorage::Empty => None,
            HeaderStorage::One((k, v)) => {
                if k.eq_ignore_ascii_case(name) {
                    Some(v.as_ref())
                } else {
                    None
                }
            }
            HeaderStorage::Heap(v) => v
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, val)| val.as_ref()),
        }
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    #[inline]
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    #[inline]
    pub fn iter(&self) -> HeaderIter<'_> {
        match &self.storage {
            HeaderStorage::Empty => HeaderIter::Empty,
            HeaderStorage::One(pair) => HeaderIter::One(Some(pair)),
            HeaderStorage::Heap(v) => HeaderIter::Heap(v.iter()),
        }
    }
}

pub enum HeaderIter<'a> {
    Empty,
    One(Option<&'a HeaderEntry>),
    Heap(std::slice::Iter<'a, HeaderEntry>),
}

impl<'a> Iterator for HeaderIter<'a> {
    type Item = (&'a str, &'a str);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            HeaderIter::Empty => None,
            HeaderIter::One(slot) => slot.take().map(|(k, v)| (k.as_ref(), v.as_ref())),
            HeaderIter::Heap(it) => it.next().map(|(k, v)| (k.as_ref(), v.as_ref())),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            HeaderIter::Empty => (0, Some(0)),
            HeaderIter::One(slot) => {
                let n = usize::from(slot.is_some());
                (n, Some(n))
            }
            HeaderIter::Heap(it) => it.size_hint(),
        }
    }
}
