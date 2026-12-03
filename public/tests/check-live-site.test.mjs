import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { installerProblem, isolationProblems, siteUrl } from "../scripts/check-live-site.mjs";

const script = fileURLToPath(new URL("../scripts/check-live-site.mjs", import.meta.url));
const isolated = {
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-embedder-policy": "require-corp",
};
const installer = "#!/bin/sh\n# mvmctl installer and uninstaller.\n";
const shell = { "content-type": "text/x-shellscript; charset=utf-8" };

// Serves `routes[path]` as [status, headers, body]; anything else is a 404.
async function serve(t, routes) {
  const server = createServer((request, response) => {
    const [status, headers, body] = routes[request.url] ?? [404, {}, ""];
    response.writeHead(status, headers).end(body);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  return `http://127.0.0.1:${server.address().port}`;
}

test("a healthy published installer passes, also behind a redirect", async (t) => {
  const base = await serve(t, {
    "/install.sh": [200, shell, installer],
    "/moved": [302, { location: "/install.sh" }, ""],
  });
  assert.equal(await installerProblem(`${base}/install.sh`), null);
  assert.equal(await installerProblem(`${base}/moved`), null);
});

test("a wrong status, content type or body fails the installer check", async (t) => {
  const base = await serve(t, {
    "/html": [200, { "content-type": "text/html" }, installer],
    "/other": [200, shell, "#!/bin/sh\n"],
  });
  assert.match(await installerProblem(`${base}/gone`), /expected HTTP 200, got 404/);
  assert.match(await installerProblem(`${base}/html`), /content type, got text\/html/);
  assert.match(await installerProblem(`${base}/other`), /installer marker is missing/);
});

test("an isolated document passes", async (t) => {
  const base = await serve(t, { "/": [200, isolated, ""] });
  assert.deepEqual(await isolationProblems(`${base}/`, 0), []);
});

test("a missing or wrong isolation header is named", async (t) => {
  const base = await serve(t, {
    "/": [200, { "cross-origin-opener-policy": "unsafe-none", "x-github-request-id": "1" }, ""],
  });
  const problems = (await isolationProblems(`${base}/`, 0)).join("\n");
  assert.match(problems, /Cross-Origin-Opener-Policy: want 'same-origin', got 'unsafe-none'/);
  assert.match(problems, /Cross-Origin-Embedder-Policy: want 'require-corp', got 'nothing'/);
  assert.match(problems, /served by GitHub Pages/);
});

test("an error status is not mistaken for a document, after retries", async (t) => {
  let requests = 0;
  const server = createServer((_, response) => {
    requests += 1;
    response.writeHead(503, isolated).end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const problems = await isolationProblems(`http://127.0.0.1:${server.address().port}/`, 0);
  assert.deepEqual(problems, ["could not fetch"]);
  assert.equal(requests, 5);
});

test("the default base URL is the site config's own domain", () => {
  assert.match(siteUrl(), /^https:\/\//);
});

test("the command line fails closed", async (t) => {
  const base = await serve(t, { "/install.sh": [200, shell, installer] });
  const run = (...args) =>
    new Promise((resolve) => spawn(process.execPath, [script, ...args], { stdio: "ignore" }).on("close", resolve));
  assert.equal(await run("installer", `${base}/install.sh`), 0);
  assert.equal(await run("installer", `${base}/gone`), 1);
  assert.equal(await run("installer"), 2);
  assert.equal(await run(), 2);
});
