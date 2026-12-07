import { describe, it, expect } from "vitest";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";

function ids(code: string): string[] {
  return new AuditEngine(createDefaultRegistry())
    .run(code)
    .map((f) => f.id)
    .sort();
}

const gated = (attribute: string): string => `
#[contractimpl]
impl Vault {
    ${attribute}
    pub fn upgrade(env: Env, admin: Address, amount: i128) {
        let client = token::Client::new(&env, &admin);
        client.transfer(&env.current_contract_address(), &admin, &amount);
        env.storage().persistent().set(&admin, &amount);
        env.storage().persistent().extend_ttl(&admin, 100, 500);
    }
}
`;

describe("attribute macro authorization (issue #2)", () => {
  it.each(["#[only_owner]", "#[only_admin]", "#[only_role(admin)]", "#[only_any_role(a, b)]"])(
    "%s gates auth, upgrade, and external-call rules",
    (attribute) => {
      expect(ids(gated(attribute))).toEqual([]);
    },
  );

  it("still flags the same body with no attribute", () => {
    expect(ids(gated(""))).toEqual(["AP-AUTH-001", "AP-CALL-001", "AP-UPG-001"]);
  });

  it("does not treat has_role as an authorization boundary", () => {
    expect(ids(gated("#[has_role(admin)]"))).toContain("AP-AUTH-001");
  });

  it("does not leak #[contractimpl] onto the first method", () => {
    const code = `
#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        env.storage().persistent().set(&to, &amount);
        env.storage().persistent().extend_ttl(&to, 100, 500);
    }
}
`;
    expect(ids(code)).toEqual(["AP-AUTH-001"]);
  });
});
