// Checks a *deployed* site over the wire. The repository has been right while
// the wire was wrong: `public/public/_headers` is a Cloudflare static-assets file
// that other hosts silently ignore, so a correct config served by the wrong host,
// or by the right host behind stale DNS, ships broken with nothing in the tree to
// show for it. `pnpm check:headers` gates the config; this gates the deployment.
//
// Usage: check-live-site.mjs installer <url>
//        check-live-site.mjs isolation [base-url] [path ...]
// The base URL defaults to the site config's own domain, and the paths to the
// landing page and the demo document.
import { readFileSync } from "node:fs";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { ISOLATION_HEADERS } from "./headers-config.mjs";

const INSTALLER_MARKER = "# mvmctl installer and uninstaller.";
const ATTEMPTS = 5;
const TIMEOUT_MS = 30_000;

// One source of truth for the domain: a copy pinned here would keep passing
// against the old one after a domain move.
export function siteUrl() {
  const config = new URL("../astro.config.mjs", import.meta.url);
  const match = readFileSync(config, "utf8").match(/^\s*site:\s*"([^"]+)"/m);
  if (match === null) throw new Error(`could not read the site URL from ${config.pathname}`);
  return match[1];
}

// Returns why the published installer is unhealthy, or null.
export async function installerProblem(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  const body = await response.text();
  if (response.status !== 200) return `expected HTTP 200, got ${response.status}`;
  const type = response.headers.get("content-type") ?? "";
  if (!type.startsWith("text/x-shellscript")) {
    return `expected text/x-shellscript content type, got ${type}`;
  }
  return body.includes(INSTALLER_MARKER) ? null : "installer marker is missing";
}

// A just-published deployment can take a moment to become reachable, and a
// transient fetch failure must not be reported as a missing header.
async function fetchHeaders(url, retryDelayMs) {
  for (let attempt = 1; attempt <= ATTEMPTS; attempt += 1) {
    try {
      const response = await fetch(url, { method: "HEAD", signal: AbortSignal.timeout(TIMEOUT_MS) });
      if (response.ok) return response.headers;
    } catch {
      // Retried below; the last attempt's failure is reported by the caller.
    }
    if (attempt < ATTEMPTS) await sleep(attempt * retryDelayMs);
  }
  return null;
}

// Returns why the document at `url` is not cross-origin isolated.
export async function isolationProblems(url, retryDelayMs = 5000) {
  const headers = await fetchHeaders(url, retryDelayMs);
  if (headers === null) return ["could not fetch"];
  const problems = Object.entries(ISOLATION_HEADERS)
    .filter(([name, want]) => headers.get(name) !== want)
    .map(([name, want]) => `${name}: want '${want}', got '${headers.get(name) ?? "nothing"}'`);
  // A GitHub Pages response explains the whole failure, so say so rather than
  // leaving someone to re-read a `_headers` file that is correct.
  if (problems.length > 0 && headers.has("x-github-request-id")) {
    problems.push(
      "served by GitHub Pages, which cannot set these headers; the site must be served by " +
        "Cloudflare Workers (.github/workflows/workers.yml)",
    );
  }
  return problems;
}

async function main([check, ...args]) {
  if (check === "installer" && args.length === 1) {
    const problem = await installerProblem(args[0]);
    if (problem !== null) throw new Error(problem);
    console.log(`ok   ${args[0]} — published installer is healthy`);
  } else if (check === "isolation") {
    // An empty base URL argument is a failed deployment output, not a request
    // for the default.
    const base = (args.length > 0 ? args[0] : siteUrl()).replace(/\/$/, "");
    const paths = args.length > 1 ? args.slice(1) : ["/", "/demo/weblinux/"];
    let failures = 0;
    for (const pathname of paths) {
      const problems = await isolationProblems(`${base}${pathname}`);
      if (problems.length === 0) {
        console.log(`ok   ${base}${pathname} — cross-origin isolated`);
        continue;
      }
      failures += 1;
      for (const problem of problems) console.error(`FAIL ${base}${pathname} — ${problem}`);
    }
    if (failures > 0) {
      throw new Error(
        `${failures} document(s) are not cross-origin isolated; the WebLinux demo will fail ` +
          "with 'SharedArrayBuffer is not defined'",
      );
    }
  } else {
    console.error("usage: check-live-site.mjs installer <url> | isolation [base-url] [path ...]");
    process.exitCode = 2;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
