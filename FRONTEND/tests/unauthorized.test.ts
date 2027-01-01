import { test } from "node:test";
import assert from "node:assert/strict";
import { getEmails, onUnauthorized } from "../src/api/api";

function stubFetch(status: number) {
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ items: [], pagination: { total: 0, limit: 1, offset: 0 } }), {
      status,
    })) as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}

test("a 401 on a data call notifies unauthorized listeners", async () => {
  const restore = stubFetch(401);
  let calls = 0;
  const off = onUnauthorized(() => {
    calls += 1;
  });
  try {
    await assert.rejects(getEmails());
    assert.equal(calls, 1);
  } finally {
    off();
    restore();
  }
});

test("a successful call does not notify, and unsubscribing works", async () => {
  const restore = stubFetch(200);
  let calls = 0;
  const off = onUnauthorized(() => {
    calls += 1;
  });
  try {
    await getEmails();
    assert.equal(calls, 0);
  } finally {
    off();
    restore();
  }

  const restore401 = stubFetch(401);
  try {
    await assert.rejects(getEmails());
    assert.equal(calls, 0);
  } finally {
    restore401();
  }
});
