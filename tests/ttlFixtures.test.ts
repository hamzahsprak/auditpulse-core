import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { AuditEngine } from "../src/engine";
import { createDefaultRegistry } from "../src/registry";
import type { Vulnerability } from "../src/types";

const CONTRACTS_ROOT = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
);

function scanContract(name: string): Vulnerability[] {
  const code = fs.readFileSync(path.join(CONTRACTS_ROOT, name), "utf-8");
  return new AuditEngine(createDefaultRegistry()).run(code);
}

describe("TTL storage fixtures (issue #3)", () => {
  it("flags TtlUnmanaged.rs once with AP-STORAGE-001 and nothing else", () => {
    const findings = scanContract("TtlUnmanaged.rs");

    // The TTL rule is file-level: one finding even though persistent,
    // temporary, and instance tiers are all accessed without extend_ttl.
    expect(findings.map((f) => f.id)).toEqual(["AP-STORAGE-001"]);
    expect(findings[0]?.severity).toBe("high");
  });

  it("reports no findings for TtlManaged.rs", () => {
    expect(scanContract("TtlManaged.rs")).toEqual([]);
  });

  it("keeps the two fixtures paired: same entrypoints, opposite verdicts", () => {
    const entrypoints = (name: string): string[] =>
      [...fs.readFileSync(path.join(CONTRACTS_ROOT, name), "utf-8").matchAll(/pub fn (\w+)/g)]
        .map((m) => m[1] ?? "")
        .sort();

    expect(entrypoints("TtlManaged.rs")).toEqual(entrypoints("TtlUnmanaged.rs"));
  });
});
