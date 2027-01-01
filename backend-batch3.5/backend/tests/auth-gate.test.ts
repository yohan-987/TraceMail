import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "fs";
import os from "os";
import path from "path";
import request from "supertest";
import { createApp } from "../src/app";
import { configureTestAnalyst, TEST_PASSWORD, TEST_USERNAME } from "./helpers/auth";

process.env.EMAIL_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "sih-authgate-"));
configureTestAnalyst();
const app = createApp();

test("data routes reject anonymous requests with 401", async () => {
  for (const url of ["/api/v1/emails", "/api/v1/gmail/status"]) {
    const res = await request(app).get(url);
    assert.equal(res.status, 401, url);
  }
});

test("a wrong password does not create a session", async () => {
  const agent = request.agent(app);
  const login = await agent.post("/api/v1/auth/login").send({ username: TEST_USERNAME, password: "nope" });
  assert.notEqual(login.status, 200);
  assert.equal((await agent.get("/api/v1/emails")).status, 401);
});

test("after login the same session can read data, and logout ends it", async () => {
  const agent = request.agent(app);
  const login = await agent.post("/api/v1/auth/login").send({ username: TEST_USERNAME, password: TEST_PASSWORD });
  assert.equal(login.status, 200);
  assert.equal((await agent.get("/api/v1/emails")).status, 200);

  await agent.post("/api/v1/auth/logout");
  assert.equal((await agent.get("/api/v1/emails")).status, 401);
});

test("health stays reachable without a session", async () => {
  assert.equal((await request(app).get("/api/v1/health")).status, 200);
});
