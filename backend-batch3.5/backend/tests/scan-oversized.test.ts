import { test } from "node:test";
import assert from "node:assert/strict";

// Must be set BEFORE app/upload module loads, since upload.ts reads
// MAX_UPLOAD_BYTES once at module import time. node:test runs each
// test file in its own process, so this doesn't leak into other files.
process.env.MAX_UPLOAD_BYTES = "1024"; // 1KB limit for this test only

test("POST /emails/scan rejects a file exceeding the configured max size", async () => {
  const { createApp } = await import("../src/app");
  const request = (await import("supertest")).default;
  const { configureTestAnalyst, TEST_USERNAME, TEST_PASSWORD } = await import("./helpers/auth");
  const app = createApp();
  configureTestAnalyst();
  const agent = request.agent(app);
  await agent.post("/api/v1/auth/login").send({ username: TEST_USERNAME, password: TEST_PASSWORD });

  const oversized = Buffer.alloc(2048, "a"); // 2KB > 1KB limit
  const res = await agent
    .post("/api/v1/emails/scan")
    .attach("file", oversized, "big.eml");

  assert.equal(res.status, 413);
  assert.equal(res.body.error.code, "UPLOAD_ERROR");
});
