/// Compact 60-bit generational handle (`28-bit gen | 32-bit slot index`), leaving the top
/// 4 bits free for io_uring / epoll operation tags inside a single `u64` user_data word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnToken(u64);

const IDX_MASK: u64 = 0xFFFF_FFFF;
const GEN_MASK: u64 = 0x0FFF_FFFF;
const GEN_SHIFT: u32 = 32;
const TAG_SHIFT: u32 = 60;

impl ConnToken {
    #[inline]
    pub const fn new(index: u32, generation: u32) -> Self {
        Self(((generation as u64 & GEN_MASK) << GEN_SHIFT) | (index as u64))
    }

    #[inline]
    pub const fn index(self) -> usize {
        (self.0 & IDX_MASK) as usize
    }

    #[inline]
    pub const fn generation(self) -> u32 {
        ((self.0 >> GEN_SHIFT) & GEN_MASK) as u32
    }

    #[inline]
    pub const fn with_tag(self, tag: u8) -> u64 {
        debug_assert!(tag < 16);
        ((tag as u64) << TAG_SHIFT) | self.0
    }

    #[inline]
    pub const fn unpack(user_data: u64) -> (u8, Self) {
        let tag = (user_data >> TAG_SHIFT) as u8;
        let token = Self(user_data & ((1u64 << TAG_SHIFT) - 1));
        (tag, token)
    }
}

struct Slot<T> {
    generation: u32,
    value: Option<T>,
    next_free: Option<u32>,
}

/// Contiguous generational slab for O(1) connection lookup with zero hashing or node allocation.
pub struct Slab<T> {
    slots: Vec<Slot<T>>,
    free_head: Option<u32>,
    len: usize,
}

impl<T> Slab<T> {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            slots: Vec::with_capacity(cap),
            free_head: None,
            len: 0,
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[allow(dead_code)]
    #[inline]
    pub fn capacity_slots(&self) -> usize {
        self.slots.len()
    }

    pub fn insert(&mut self, value: T) -> ConnToken {
        self.len += 1;
        if let Some(idx) = self.free_head {
            let slot = &mut self.slots[idx as usize];
            self.free_head = slot.next_free;
            slot.next_free = None;
            slot.value = Some(value);
            ConnToken::new(idx, slot.generation)
        } else {
            let idx = self.slots.len() as u32;
            self.slots.push(Slot {
                generation: 1,
                value: Some(value),
                next_free: None,
            });
            ConnToken::new(idx, 1)
        }
    }

    #[inline]
    pub fn get(&self, token: ConnToken) -> Option<&T> {
        let slot = self.slots.get(token.index())?;
        if slot.generation == token.generation() {
            slot.value.as_ref()
        } else {
            None
        }
    }

    #[inline]
    pub fn get_mut(&mut self, token: ConnToken) -> Option<&mut T> {
        let slot = self.slots.get_mut(token.index())?;
        if slot.generation == token.generation() {
            slot.value.as_mut()
        } else {
            None
        }
    }

    pub fn remove(&mut self, token: ConnToken) -> Option<T> {
        let idx = token.index();
        let slot = self.slots.get_mut(idx)?;
        if slot.generation != token.generation() {
            return None;
        }
        let val = slot.value.take()?;
        slot.generation = slot.generation.wrapping_add(1) & (GEN_MASK as u32);
        if slot.generation == 0 {
            slot.generation = 1;
        }
        slot.next_free = self.free_head;
        self.free_head = Some(idx as u32);
        self.len -= 1;
        Some(val)
    }

    pub fn active_tokens(&self) -> Vec<ConnToken> {
        let mut out = Vec::with_capacity(self.len);
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.value.is_some() {
                out.push(ConnToken::new(idx as u32, slot.generation));
            }
        }
        out
    }
}
