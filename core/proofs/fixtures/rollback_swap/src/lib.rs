//! Broken on purpose: Swap takes any valid snapshot, older ones included.
//! proofs/laws/swap.test.mjs asserts this is refuted.

// MARK: - Snapshot swap

/// What the extension has loaded. A candidate snapshot replaces the active
/// one only when its format is the supported one, its checksum holds, and
/// its generation is newer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swap {
    pub supported: u32,
    pub has_active: bool,
    pub generation: u64,
    pub format: u32,
    pub checksum_ok: bool,
}

impl Swap {
    pub fn new(supported: u32) -> Swap {
        Swap { supported, has_active: false, generation: 0, format: 0, checksum_ok: false }
    }

    pub fn accepts(&self, format: u32, generation: u64, checksum_ok: bool) -> bool {
        format == self.supported && checksum_ok && generation > 0
    }

    /// Takes the candidate if it is accepted; returns whether it was.
    pub fn offer(&mut self, format: u32, generation: u64, checksum_ok: bool) -> bool {
        let accepted = self.accepts(format, generation, checksum_ok);
        if accepted {
            self.has_active = true;
            self.generation = generation;
            self.format = format;
            self.checksum_ok = checksum_ok;
        }
        accepted
    }
}

