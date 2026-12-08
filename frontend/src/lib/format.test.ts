// Tests for display helpers.

import { describe, expect, it } from "vitest";
import { byRisk, count, purlLabel, purlParts, seconds, severityWord } from "./format";

describe("format", () => {
  it("decodes scoped npm purls", () => {
    expect(purlParts("pkg:npm/%40snyk/cli-interface@1.5.0")).toEqual({ type: "npm", name: "@snyk/cli-interface", version: "1.5.0" });
    expect(purlLabel("pkg:github/actions/checkout@v3")).toBe("actions/checkout@v3");
    expect(purlLabel("pkg:pypi/requests")).toBe("requests");
  });

  it("words durations and counts", () => {
    expect(seconds(0.2)).toBe("under 1 s");
    expect(seconds(75)).toBe("1 min 15 s");
    expect(count(1, "plan")).toBe("1 plan");
    expect(count(1649, "edge")).toBe("1,649 edges");
  });

  it("never shows a severity as colour alone", () => {
    expect(severityWord("high")).toBe("High");
    expect(severityWord(null)).toBe("Unknown");
  });

  it("orders by band, then score", () => {
    const rows = [
      { band: "medium" as const, score: 60 },
      { band: "high" as const, score: 70 },
      { band: "high" as const, score: 80 },
    ];
    expect(rows.sort(byRisk).map((r) => r.score)).toEqual([80, 70, 60]);
  });
});
