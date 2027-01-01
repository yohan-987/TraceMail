import { before } from "node:test";
import request from "supertest";
import type { Express } from "express";
import { hashPassword } from "../../src/utils/password";

export const TEST_USERNAME = "test-analyst";
export const TEST_PASSWORD = "test-password";

// Every data route sits behind requireAuth (Batch 5). Point the login
// route at a known test credential.
export function configureTestAnalyst(): void {
  process.env.ANALYST_USERNAME = TEST_USERNAME;
  process.env.ANALYST_PASSWORD_HASH = hashPassword(TEST_PASSWORD);
}

// A supertest agent that logs in once before the file's tests run and keeps
// the session cookie, so tests can call protected routes the way the
// frontend does. Use plain `request(app)` for tests that must be anonymous.
export function createAuthedAgent(app: Express) {
  const agent = request.agent(app);
  before(async () => {
    configureTestAnalyst();
    const res = await agent
      .post("/api/v1/auth/login")
      .send({ username: TEST_USERNAME, password: TEST_PASSWORD });
    if (res.status !== 200) {
      throw new Error(`test login failed with status ${res.status}`);
    }
  });
  return agent;
}
