// RPL server — automated smoke test (Phase 12).
//
// Pure Node (built-in fetch + child_process), no extra dependencies.
//
//   npm run test:smoke
//
// What it does: spawns the real server (node index.js) as a child
// process with MONGODB_URI deliberately EMPTY (no database), waits for
// /health, and asserts the no-database / hardening behavior:
//   - /health shape + security headers (Phase 12)
//   - protected endpoints answer 401 without a token
//   - public endpoints answer 503 without a database
//   - unknown routes answer a JSON 404
//   - malformed JSON answers 400 (not 500)
//   - an invalid public id never produces a 500
//   - the strict auth rate limit (30 / 10 min / IP) trips with a 429
//
// It does NOT test any database-backed behavior — that requires a real
// MongoDB (see docs/TESTING.md). Exit code is non-zero on any failure.

import { spawn } from "node:child_process";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

const serverDir = dirname(dirname(fileURLToPath(import.meta.url)));

const results = [];
function check(name, ok, detail = "") {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
}

async function startServer(port) {
  const child = spawn("node", ["index.js"], {
    cwd: serverDir,
    env: {
      ...process.env,
      PORT: String(port),
      // Empty (not deleted) so dotenv cannot refill it from server/.env:
      // the server treats "" as not configured, which is what we test.
      MONGODB_URI: "",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stderr.on("data", (chunk) => {
    process.stderr.write(`[server:${port}] ${chunk}`);
  });
  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 20_000;
  for (;;) {
    try {
      const res = await fetch(`${base}/health`);
      if (res.ok) return { child, base };
    } catch {
      // not up yet
    }
    if (Date.now() > deadline) {
      child.kill("SIGKILL");
      throw new Error(`server on port ${port} did not become healthy`);
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

async function main() {
  // ------------------------------------------------------------------
  // Server instance 1: health, headers, auth, public, 404, JSON, ids.
  // ------------------------------------------------------------------
  const { child, base } = await startServer(5055);
  try {
    // (a) /health
    const healthRes = await fetch(`${base}/health`);
    const health = await healthRes.json().catch(() => ({}));
    check(
      "GET /health → 200 with db 'not_configured'",
      healthRes.status === 200 && health.db === "not_configured",
      `status=${healthRes.status} db=${health.db}`
    );

    // (b) security headers
    check(
      "security headers present, X-Powered-By absent",
      healthRes.headers.get("x-content-type-options") === "nosniff" &&
        healthRes.headers.get("x-frame-options") === "DENY" &&
        healthRes.headers.get("referrer-policy") === "no-referrer" &&
        healthRes.headers.get("x-powered-by") === null,
      `xcto=${healthRes.headers.get("x-content-type-options")} xfo=${healthRes.headers.get("x-frame-options")} xpb=${healthRes.headers.get("x-powered-by")}`
    );

    // (c) protected endpoints without a token → 401
    const protectedEndpoints = [
      ["GET", "/teams"],
      ["GET", "/players"],
      ["POST", "/registrations"],
      ["GET", "/admin/stats"],
      ["GET", "/admin/users"],
      ["POST", "/matches"],
      ["PATCH", "/matches/x/score"],
      ["POST", "/results"],
      ["GET", "/notifications"],
      ["GET", "/reports"],
      ["GET", "/captain/dashboard"],
      ["GET", "/moderator/dashboard"],
    ];
    for (const [method, path] of protectedEndpoints) {
      const res = await fetch(`${base}${path}`, { method });
      check(`${method} ${path} without token → 401`, res.status === 401, `status=${res.status}`);
    }

    // (d) public endpoints without a database → 503
    for (const path of ["/public/home", "/public/tournaments"]) {
      const res = await fetch(`${base}${path}`);
      check(`GET ${path} without DB → 503`, res.status === 503, `status=${res.status}`);
    }

    // (e) unknown route → JSON 404
    const notFoundRes = await fetch(`${base}/definitely-not-a-route`);
    const notFoundBody = await notFoundRes.json().catch(() => null);
    check(
      "unknown route → 404 JSON",
      notFoundRes.status === 404 && notFoundBody?.code === "NOT_FOUND",
      `status=${notFoundRes.status} code=${notFoundBody?.code}`
    );

    // (f) malformed JSON → 400 (not 500)
    const badJsonRes = await fetch(`${base}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{this is not json",
    });
    check(
      "malformed JSON POST /auth/refresh → 400",
      badJsonRes.status === 400,
      `status=${badJsonRes.status}`
    );

    // (g) invalid public id must never be a 500 (503 without DB is fine)
    const badIdRes = await fetch(`${base}/public/teams/not-an-id`);
    check(
      "GET /public/teams/not-an-id → not 500",
      badIdRes.status !== 500,
      `status=${badIdRes.status}`
    );
  } finally {
    child.kill("SIGTERM");
  }

  // ------------------------------------------------------------------
  // Server instance 2 (fresh counters): strict auth rate limit.
  // The strict limiter allows 30 requests / 10 min / IP on
  // /auth/refresh, so a 429 must appear within 40 rapid attempts.
  // A fresh instance guarantees no earlier check consumed the budget.
  // ------------------------------------------------------------------
  const second = await startServer(5056);
  try {
    let firstLimitedAt = null;
    for (let attempt = 1; attempt <= 40; attempt += 1) {
      const res = await fetch(`${second.base}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ attempt }),
      });
      if (res.status === 429) {
        firstLimitedAt = attempt;
        break;
      }
    }
    check(
      "strict rate limit on POST /auth/refresh trips (429 within 40 attempts)",
      firstLimitedAt !== null,
      firstLimitedAt ? `first 429 at attempt ${firstLimitedAt}` : "no 429 seen"
    );
  } finally {
    second.child.kill("SIGTERM");
  }

  const failed = results.filter((r) => !r.ok);
  console.log(
    `\nSmoke summary: ${results.length - failed.length}/${results.length} passed, ${failed.length} failed.`
  );
  if (failed.length > 0) {
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error("Smoke test crashed:", error);
  process.exitCode = 1;
});
