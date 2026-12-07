//! Edge-case TTL fixture: storage tiers accessed with no TTL extension.
//!
//! Scan target for AuditPulse issue #3. Every tier (persistent, temporary,
//! instance) is written and read back, authorization is present, and no
//! other rule pattern is used, so the only expected finding is the
//! file-level AP-STORAGE-001 (missing extend_ttl). Entries written here
//! can expire silently: persistent/temporary reads then return None.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlUnmanaged;

#[contractimpl]
impl TtlUnmanaged {
    /// Persistent write with no extend_ttl: the entry may expire.
    pub fn put_persistent(env: Env, admin: Address, key: Symbol, value: i128) {
        admin.require_auth();
        env.storage().persistent().set(&key, &value);
    }

    /// Temporary write with no extend_ttl: short-lived by design, and
    /// nothing here keeps it alive past its initial lifetime.
    pub fn put_temporary(env: Env, admin: Address, key: Symbol, value: i128) {
        admin.require_auth();
        env.storage().temporary().set(&key, &value);
    }

    /// Instance write with no extend_ttl on the instance entry itself.
    pub fn put_instance(env: Env, admin: Address, key: Symbol, value: i128) {
        admin.require_auth();
        env.storage().instance().set(&key, &value);
    }

    /// Reads fall back to 0 instead of unwrapping, so an expired entry is
    /// indistinguishable from a stored zero -- the edge case this fixture
    /// exists to pin down.
    pub fn get_persistent(env: Env, key: Symbol) -> i128 {
        env.storage().persistent().get(&key).unwrap_or(0)
    }

    pub fn get_temporary(env: Env, key: Symbol) -> i128 {
        env.storage().temporary().get(&key).unwrap_or(0)
    }
}
