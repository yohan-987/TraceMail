import { test } from "node:test";
import assert from "node:assert/strict";
import { isSameOrSubdomain } from "../src/lib/domainMatch";

test("exact and subdomain hosts match the sender domain", () => {
  assert.equal(isSameOrSubdomain("paypal.com", "paypal.com"), true);
  assert.equal(isSameOrSubdomain("www.paypal.com", "paypal.com"), true);
  assert.equal(isSameOrSubdomain("WWW.PayPal.com", "paypal.COM"), true);
});

test("look-alike hosts that merely end with the domain do not match", () => {
  assert.equal(isSameOrSubdomain("evil-paypal.com", "paypal.com"), false);
  assert.equal(isSameOrSubdomain("paypal.com.evil.io", "paypal.com"), false);
});
