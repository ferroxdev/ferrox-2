use super::Lanes;

macro_rules! rols {
    ($($name:ident => $n:expr),* $(,)?) => {
        $(
            #[inline]
            fn $name(x: u32) -> u32 { x.rotate_left($n) }
        )*
    };
}
rols!(rotl16 => 16, rotl12 => 12, rotl8 => 8, rotl7 => 7);

#[derive(Clone, Copy)]
pub(crate) struct U4(pub(crate) [u32; 4]);

impl core::fmt::Debug for U4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("U4").field(&self.0).finish()
    }
}

impl Lanes for U4 {
    const LANES: usize = 4;

    unsafe fn from_lanes(words: &[u32]) -> Self {
        let w: [u32; 4] = words.try_into().expect("U4 needs exactly 4 lanes");
        Self(w)
    }

    #[inline]
    fn add(self, o: Self) -> Self {
        Self([
            self.0[0].wrapping_add(o.0[0]),
            self.0[1].wrapping_add(o.0[1]),
            self.0[2].wrapping_add(o.0[2]),
            self.0[3].wrapping_add(o.0[3]),
        ])
    }

    #[inline]
    fn bitxor(self, o: Self) -> Self {
        Self([
            self.0[0] ^ o.0[0],
            self.0[1] ^ o.0[1],
            self.0[2] ^ o.0[2],
            self.0[3] ^ o.0[3],
        ])
    }

    #[inline]
    fn rotl16(self) -> Self {
        Self(self.0.map(rotl16))
    }

    #[inline]
    fn rotl12(self) -> Self {
        Self(self.0.map(rotl12))
    }

    #[inline]
    fn rotl8(self) -> Self {
        Self(self.0.map(rotl8))
    }

    #[inline]
    fn rotl7(self) -> Self {
        Self(self.0.map(rotl7))
    }

    #[inline]
    fn rot_chunks(self, n: usize) -> Self {
        let a = self.0;
        Self([a[n % 4], a[(n + 1) % 4], a[(n + 2) % 4], a[(n + 3) % 4]])
    }

    #[inline]
    fn with_counters(self, first: u32) -> Self {
        let mut w = self.0;
        w[0] = first;
        Self(w)
    }

    #[inline]
    unsafe fn xor_chunk(self, _c: usize, dst: *mut u8) {
        for (i, w) in self.0.into_iter().enumerate() {
            let at = unsafe { dst.add(i * 4) };
            let mut cur = [0u8; 4];
            unsafe { core::ptr::copy_nonoverlapping(at, cur.as_mut_ptr(), 4) };
            let out = (u32::from_le_bytes(cur) ^ w).to_le_bytes();
            unsafe { core::ptr::copy_nonoverlapping(out.as_ptr(), at, 4) };
        }
    }

    #[inline]
    unsafe fn xor_chunk_from(self, _c: usize, src: &[u8; 16], dst: *mut u8) {
        for (i, (src, w)) in src.as_chunks::<4>().0.iter().zip(self.0).enumerate() {
            let out = (u32::from_le_bytes(*src) ^ w).to_le_bytes();
            unsafe { core::ptr::copy_nonoverlapping(out.as_ptr(), dst.add(i * 4), 4) };
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn xor_block_impl<const FROM: bool>(
    state: &[u32; 16],
    counter: u32,
    src: &[u8],
    out: super::Dst,
) -> u32 {
    let mut state = *state;
    state[12] = counter;

    let mut regs = [[U4([0; 4]); 4]; 1];
    for g in 0..4 {
        regs[0][g] = U4(state[4 * g..4 * g + 4].try_into().expect("4 words"));
    }
    let init = regs;

    super::rounds::<U4, 1>(&mut regs);

    for g in 0..4 {
        regs[0][g] = regs[0][g].add(init[0][g]);
    }

    let chunks = out.len() / 16;
    let tail_at = chunks * 16;
    let rest = out.len() - tail_at;
    for (ci, reg) in regs[0].iter().enumerate().take(chunks) {
        let at = ci * 16;
        let dst = unsafe { out.ptr().add(at) };
        if FROM {
            let source: &[u8; 16] = src[at..at + 16]
                .try_into()
                .expect("the source and the destination split alike");
            unsafe { reg.xor_chunk_from(0, source, dst) };
        } else {
            unsafe { reg.xor_chunk(0, dst) };
        }
    }
    for (i, word) in regs[0]
        .iter()
        .flat_map(|r| r.0.iter())
        .skip(chunks * 4)
        .enumerate()
    {
        let off = i * 4;
        if off >= rest {
            break;
        }
        let ks = word.to_le_bytes();
        let n = 4.min(rest - off);
        for (j, k) in ks.iter().copied().take(n).enumerate() {
            let at = tail_at + off + j;
            let byte = if FROM {
                src[at] ^ k
            } else {
                unsafe { out.ptr().add(at).read() ^ k }
            };
            unsafe { out.ptr().add(at).write(byte) };
        }
    }
    1
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
pub(crate) fn xor_block(state: &[u32; 16], counter: u32, out: &mut [u8]) -> u32 {
    xor_block_impl::<false>(state, counter, &[], super::Dst::from_mut(out))
}

#[cfg(test)]
mod tests {
    use super::{Lanes, U4};

    /// The lane folds four keystream words into the caller's bytes, so a mid-record destination must match an aligned one; a `*mut u32` from a byte pointer is undefined at an odd offset and aligned tests pass either way, hence all sixteen alignments.
    #[test]
    fn every_destination_alignment_yields_the_same_stream() {
        let words = U4([0x0102_0304, 0xEFFF_7FFF, 0x8000_0001, 0xFFFF_FFFF]);
        let mut expected = [0u8; 16];
        unsafe { Lanes::xor_chunk(words, 0, expected.as_mut_ptr()) };
        for offset in 0..16usize {
            let mut room = [0u8; 32];
            let tail = &mut room[offset..offset + 16];
            let dst: &mut [u8; 16] = tail.try_into().expect("sixteen bytes");
            unsafe { Lanes::xor_chunk(words, 0, dst.as_mut_ptr()) };
            assert_eq!(*dst, expected, "offset {offset} diverged");
        }
    }
}
