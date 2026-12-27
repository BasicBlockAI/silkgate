//! Wait-free 16-slot hourly epoch key and polymorphic micro-VM cache.
//!
//! Combines stack-only `Hkdf<Sha384>` (zero heap `malloc` contention across worker threads) with
//! `AWS-LC` hardware `AES-NI` / `VPCLMULQDQ` `AES-256-GCM` contexts and thread-local `ArcSwap`
//! borrowing (zero shared `Arc` atomic refcount cache-line bouncing across CPU sockets).

use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use aws_lc_rs::aead::{AES_256_GCM, LessSafeKey, UnboundKey};
use hkdf::Hkdf;
use sha2::Sha384;
use silkgate_proto::vm::{
    OPCODE_COUNT, VM_PROGRAM_LEN, derive_hourly_vm_spec, split_vm_program_words,
};
use zeroize::Zeroizing;

use super::secret::MASTER_SECRET_LEN;

const EPOCH_RING_SLOTS: usize = 16;

/// Pre-derived cryptographic keys and polymorphic micro-VM specification for a single `epoch_hour`.
pub(crate) struct HourlyEpochDerived {
    pub(crate) epoch_hour: u64,
    pub(crate) master_cache_tag: u64,
    pub(crate) cookie_epoch_key: Zeroizing<[u8; 32]>,
    pub(crate) challenge_aead: Option<LessSafeKey>,
    pub(crate) vm_seed: u64,
    pub(crate) vm_opcode_map: [u8; OPCODE_COUNT],
    pub(crate) vm_program: [u8; VM_PROGRAM_LEN],
    pub(crate) api_session_hkdf: Hkdf<Sha384>,
    pub(crate) api_opcode_map_le: u64,
    pub(crate) api_prog_lo_le: u64,
    pub(crate) api_prog_hi_le: u64,
}

impl fmt::Debug for HourlyEpochDerived {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HourlyEpochDerived")
            .field("epoch_hour", &self.epoch_hour)
            .finish_non_exhaustive()
    }
}

impl HourlyEpochDerived {
    fn derive(master_bytes: &[u8; MASTER_SECRET_LEN], epoch_hour: u64) -> Self {
        let hour_be = epoch_hour.to_be_bytes();

        // 1. Non-secret domain-separated cache namespace tag + Cookie hourly epoch key `K_epoch(h)`:
        let hk_cookie_root = Hkdf::<Sha384>::new(Some(b"silkgate-v1-epoch"), master_bytes);
        let mut cache_tag_bytes = [0_u8; 8];
        let _ = hk_cookie_root.expand(b"sg-cache-ns-tag1", &mut cache_tag_bytes);
        let master_cache_tag = u64::from_be_bytes(cache_tag_bytes);

        let mut cookie_info = [0_u8; 16];
        let (cookie_prefix, cookie_hour_slot) = cookie_info.split_at_mut(8);
        cookie_prefix.copy_from_slice(b"sg-epoch");
        cookie_hour_slot.copy_from_slice(&hour_be);
        let mut cookie_epoch_key = Zeroizing::new([0_u8; 32]);
        let _ = hk_cookie_root.expand(&cookie_info, &mut *cookie_epoch_key);

        // 2. Pre-keyed challenge token hardware `AES-256-GCM` cipher (`derive_challenge_key`):
        let hk_chal = Hkdf::<Sha384>::new(Some(b"silkgate-v1-chal-tok"), &*cookie_epoch_key);
        let mut challenge_raw_key = Zeroizing::new([0_u8; 32]);
        let _ = hk_chal.expand(b"sg-challenge-aead-v1", &mut *challenge_raw_key);
        let challenge_aead = UnboundKey::new(&AES_256_GCM, &*challenge_raw_key)
            .ok()
            .map(LessSafeKey::new);

        // 3. Hourly visitor challenge polymorphic micro-VM specification:
        let hk_vm = Hkdf::<Sha384>::new(Some(b"silkgate-v1-vm"), master_bytes);
        let mut vm_info = [0_u8; 16];
        let (vm_prefix, vm_hour_slot) = vm_info.split_at_mut(8);
        vm_prefix.copy_from_slice(b"sg-vmsed");
        vm_hour_slot.copy_from_slice(&hour_be);
        let mut vm_seed_bytes = [0_u8; 8];
        let _ = hk_vm.expand(&vm_info, &mut vm_seed_bytes);
        let vm_seed = u64::from_be_bytes(vm_seed_bytes);
        let (vm_opcode_map, vm_program) = derive_hourly_vm_spec(vm_seed);

        // 4. Dynamic API Shield pre-extracted stack `Hkdf<Sha384>` & micro-VM words:
        let hk_api_root = Hkdf::<Sha384>::new(Some(b"silkgate-api-shield-v1"), master_bytes);
        let mut api_epoch_info = [0_u8; 24];
        let (api_prefix, api_epoch_slot) = api_epoch_info.split_at_mut(16);
        api_prefix.copy_from_slice(b"sg-api-epoch-key");
        api_epoch_slot.copy_from_slice(&hour_be);
        let mut api_epoch_key = Zeroizing::new([0_u8; 32]);
        let _ = hk_api_root.expand(&api_epoch_info, &mut *api_epoch_key);

        let mut api_vm_info = [0_u8; 24];
        let (api_vm_prefix, api_vm_slot) = api_vm_info.split_at_mut(16);
        api_vm_prefix.copy_from_slice(b"sg-api-vm-hourly");
        api_vm_slot.copy_from_slice(&hour_be);
        let mut api_vm_seed_bytes = Zeroizing::new([0_u8; 8]);
        let _ = hk_api_root.expand(&api_vm_info, &mut *api_vm_seed_bytes);
        let (api_opcodes, api_program) =
            derive_hourly_vm_spec(u64::from_le_bytes(*api_vm_seed_bytes));
        let (api_prog_lo_le, api_prog_hi_le) = split_vm_program_words(&api_program);
        let api_session_hkdf = Hkdf::<Sha384>::new(Some(b"sg-api-session-sig"), &*api_epoch_key);

        Self {
            epoch_hour,
            master_cache_tag,
            cookie_epoch_key,
            challenge_aead,
            vm_seed,
            vm_opcode_map,
            vm_program,
            api_session_hkdf,
            api_opcode_map_le: u64::from_le_bytes(api_opcodes),
            api_prog_lo_le,
            api_prog_hi_le,
        }
    }
}

/// Lock-free 16-hour ring cache of [`HourlyEpochDerived`] states attached to a `MasterSecret`.
#[derive(Debug)]
pub(crate) struct HourlyEpochCache {
    slots: ArcSwap<[Option<Arc<HourlyEpochDerived>>; EPOCH_RING_SLOTS]>,
}

impl Default for HourlyEpochCache {
    fn default() -> Self {
        Self::new()
    }
}

impl HourlyEpochCache {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            slots: ArcSwap::from_pointee(std::array::from_fn(|_| None)),
        }
    }

    /// Borrows [`HourlyEpochDerived`] in place via thread-local `ArcSwap::load()` with zero atomic refcount writes.
    pub(crate) fn with_epoch<R>(
        &self,
        master_bytes: &[u8; MASTER_SECRET_LEN],
        epoch_hour: u64,
        f: impl FnOnce(&HourlyEpochDerived) -> R,
    ) -> R {
        let slot_index = usize::try_from(epoch_hour & 0x0F).unwrap_or(0);
        let snapshot = self.slots.load();
        if let Some(Some(cached)) = snapshot.get(slot_index)
            && cached.epoch_hour == epoch_hour
        {
            return f(cached);
        }
        drop(snapshot);

        let derived = Arc::new(HourlyEpochDerived::derive(master_bytes, epoch_hour));
        self.slots.rcu(|current| {
            let mut next = (**current).clone();
            if let Some(slot) = next.get_mut(slot_index) {
                *slot = Some(Arc::clone(&derived));
            }
            next
        });
        f(&derived)
    }
}
