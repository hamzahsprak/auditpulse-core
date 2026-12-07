//! Edge-case TTL fixture: every storage tier paired with a TTL extension.
//!
//! Scan target for AuditPulse issue #3, the managed counterpart of
//! TtlUnmanaged.rs. Persistent and temporary entries are extended with
//! extend_ttl right after each write, and the instance entry is extended
//! as well, so the scanner must report no findings for this file.

use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TtlManaged;

#[contractimpl]
impl TtlManaged {
    /// Persistent write immediately followed by a TTL extension.
    pub fn put_persistent(env: Env, admin: Address, key: Symbol, value: i128) {
        admin.require_auth();
        let storage = env.storage().persistent();
        storage.set(&key, &value);
        storage.extend_ttl(&key, 100, 500);
    }

    /// Temporary write with an explicit, longer lifetime.
    pub fn put_temporary(env: Env, admin: Address, key: Symbol, value: i128) {
        admin.require_auth();
        let storage = env.storage().temporary();
        storage.set(&key, &value);
        storage.extend_ttl(&key, 50, 200);
    }

    /// Instance write plus extension of the instance entry itself.
    pub fn put_instance(env: Env, admin: Address, key: Symbol, value: i128) {
        admin.require_auth();
        let storage = env.storage().instance();
        storage.set(&key, &value);
        storage.extend_ttl(100, 500);
    }

    pub fn get_persistent(env: Env, key: Symbol) -> i128 {
        env.storage().persistent().get(&key).unwrap_or(0)
    }

    pub fn get_temporary(env: Env, key: Symbol) -> i128 {
        env.storage().temporary().get(&key).unwrap_or(0)
    }
}
