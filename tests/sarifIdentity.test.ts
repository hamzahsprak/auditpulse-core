import { describe, it, expect } from "vitest";
import { renderSarif } from "../src/reporting/sarif";
import type { FileFinding, ScanReport } from "../src/scanner";

function finding(overrides: Partial<FileFinding> & { file: string }): FileFinding {
  return {
    id: "AP-AUTH-001",
    message: "Authorization-sensitive operations are not gated.",
    severity: "critical",
    confidence: "high",
    location: { line: 7, function: "withdraw" },
    remediation: "Add env.require_auth(&account).",
    ...overrides,
  } as FileFinding;
}

function report(findings: FileFinding[]): ScanReport {
  return { target: "contracts", findings, filesScanned: 2 };
}

const ruleDescriptions = new Map([
  ["AP-AUTH-001", "Detects authorization-sensitive operations without require_auth."],
  ["AP-DEBUG-001", "Detects debug macros left in production code."],
]);

describe("SARIF result identity (issue #1)", () => {
  it("points ruleIndex at the matching driver rule", () => {
    const log = JSON.parse(
      renderSarif(
        report([
          finding({ id: "AP-DEBUG-001", severity: "low", file: "b.rs" }),
          finding({ file: "a.rs" }),
          finding({ id: "AP-DEBUG-001", severity: "low", file: "c.rs" }),
        ]),
        { ruleDescriptions },
      ),
    ) as any;

    const rules = log.runs[0].tool.driver.rules;
    for (const result of log.runs[0].results) {
      expect(rules[result.ruleIndex].id).toBe(result.ruleId);
    }
  });

  it("emits a stable partial fingerprint that ignores line shifts", () => {
    const at = (line: number): any =>
      JSON.parse(
        renderSarif(report([finding({ file: "a.rs", location: { line, function: "withdraw" } })]), {
          ruleDescriptions,
        }),
      ).runs[0].results[0];

    const first = at(7);
    expect(first.partialFingerprints["auditpulse/v1"]).toMatch(/^[0-9a-f]{8}$/);
    // Same finding after unrelated edits push it down the file: same alert.
    expect(at(42).partialFingerprints).toEqual(first.partialFingerprints);
  });

  it("gives different findings different fingerprints", () => {
    const log = JSON.parse(
      renderSarif(
        report([
          finding({ file: "a.rs" }),
          finding({ file: "b.rs" }),
          finding({ id: "AP-DEBUG-001", severity: "low", file: "a.rs", message: "dbg!" }),
        ]),
        { ruleDescriptions },
      ),
    ) as any;

    const prints = log.runs[0].results.map(
      (r: any) => r.partialFingerprints["auditpulse/v1"],
    );
    expect(new Set(prints).size).toBe(3);
  });
});
