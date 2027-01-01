import { test } from "node:test";
import assert from "node:assert/strict";
import { formatEmailDate, emailDateValue } from "../src/lib/dates";

test("formatEmailDate shows ISO dates as UTC and never invents a date", () => {
  assert.equal(formatEmailDate("2026-12-01T09:05:59.000Z"), "2026-12-01 09:05 UTC");
  assert.equal(formatEmailDate(""), "—");
  assert.equal(formatEmailDate(undefined), "—");
  assert.equal(formatEmailDate("not a date"), "not a date");
});

test("emailDateValue orders by instant, with missing dates oldest", () => {
  const a = emailDateValue("2026-12-01T10:00:00+05:30"); // 04:30Z
  const b = emailDateValue("2026-12-01T05:00:00Z");
  assert.ok(b > a);
  assert.equal(emailDateValue(""), Number.NEGATIVE_INFINITY);
});
