import { test } from "node:test";
import assert from "node:assert/strict";
import { mapApiEmailToUiEmail } from "../src/api/emailMapper";
import {
  authDisplayTone,
  normalizeAuthResult,
  scoreText,
  verdictView,
} from "../src/lib/verdict";

test("inconclusive is neutral, never the safe/green verdict", () => {
  const v = verdictView("inconclusive");
  assert.equal(v.badge, "neutral");
  assert.equal(v.isAlert, false);
  assert.notEqual(v.textClass, verdictView("safe").textClass);
});

test("a missing score renders as a dash, not 0", () => {
  assert.equal(scoreText("inconclusive", 0), "—");
  assert.equal(scoreText("safe", 4), "4");
});

test("softfail and neutral are not shown as a pass", () => {
  assert.equal(authDisplayTone("pass"), "good");
  assert.equal(authDisplayTone("softfail"), "warn");
  assert.equal(authDisplayTone("fail"), "bad");
  assert.equal(authDisplayTone("neutral"), "unknown");
  assert.equal(authDisplayTone("none"), "unknown");
  assert.equal(authDisplayTone(undefined), "unknown");
});

test("mapper keeps real auth results instead of collapsing to none", () => {
  assert.equal(normalizeAuthResult("SoftFail"), "softfail");
  assert.equal(normalizeAuthResult("temperror"), "temperror");
  assert.equal(normalizeAuthResult("bogus"), "none");
  assert.equal(normalizeAuthResult(undefined), "none");
});

test("detail record: confidence and coverage come from risk, not invented", () => {
  const mapped = mapApiEmailToUiEmail({
    emailId: "e1",
    risk: { score: 40, level: "moderate", classification: "suspicious", confidence: 0.62, evidenceCoverage: 0.8 },
    authentication: { spf: { result: "softfail" }, dkim: { result: "pass" }, dmarc: { result: "none" } },
    iocs: { ips: ["203.0.113.5"], domains: ["example.test"] },
  });
  assert.equal(mapped.status, "suspicious");
  assert.equal(mapped.confidence, 0.62);
  assert.equal(mapped.evidenceCoverage, 0.8);
  assert.equal(mapped.spf, "softfail");
  assert.equal(mapped.indicators.length, 2);
  assert.ok(mapped.indicators.every((i) => i.reputation === "unknown"));
});

test("null risk score maps to inconclusive with no confidence", () => {
  const mapped = mapApiEmailToUiEmail({
    emailId: "e2",
    risk: { score: null, level: null, classification: null },
  });
  assert.equal(mapped.status, "inconclusive");
  assert.equal(mapped.confidence, undefined);
});
