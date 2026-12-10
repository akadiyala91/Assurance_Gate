const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { evaluatePolicy, isSupportedManifest, isUnsupportedManifest, packageNamesFromManifest } = require("./policy-engine");

const ROOT = __dirname;
const DATA_DIR = path.resolve(process.env.ASSURANCE_GATE_DATA_DIR || path.join(ROOT, "data"));
const STORE_FILE = path.join(DATA_DIR, "store.json");
const MAX_BODY_BYTES = 5 * 1024 * 1024;
const MAX_FILES_PER_PULL_REQUEST = 3000;
const POLICY_PRESETS = {
  "Healthcare Secure SDLC": "healthcare-secure-sdlc",
  "Third-party Dependency Review": "third-party-dependency-review"
};
const SUPPORTED_STATIC_FILES = new Set(["index.html", "styles.css", "app.js"]);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function getConfiguration() {
  const appId = process.env.GITHUB_APP_ID;
  const keyPath = process.env.GITHUB_APP_PRIVATE_KEY_PATH;
  let privateKey = process.env.GITHUB_APP_PRIVATE_KEY;
  if (!privateKey && keyPath) {
    try {
      privateKey = fs.readFileSync(path.resolve(keyPath), "utf8");
    } catch (error) {
      console.error("Unable to read the GitHub App private key file.", error.message);
    }
  }
  if (privateKey) privateKey = privateKey.replace(/\\n/g, "\n");
  let privateKeyValid = false;
  if (privateKey) {
    try {
      crypto.createPrivateKey(privateKey);
      privateKeyValid = true;
    } catch {
      privateKeyValid = false;
    }
  }
  const installationId = process.env.GITHUB_APP_INSTALLATION_ID;
  const webhookSecret = process.env.GITHUB_WEBHOOK_SECRET;
  const auditSecret = process.env.ASSURANCE_GATE_AUDIT_SECRET;
  const webhookUrl = process.env.GITHUB_WEBHOOK_URL || "";
  let validWebhookUrl = false;
  try {
    const parsedWebhookUrl = new URL(webhookUrl);
    // Any public HTTPS URL is accepted: relays such as smee.io use their own
    // channel paths and forward to the local /webhooks/github listener.
    validWebhookUrl = parsedWebhookUrl.protocol === "https:"
      && !parsedWebhookUrl.username
      && !parsedWebhookUrl.password
      && !["localhost", "127.0.0.1", "::1"].includes(parsedWebhookUrl.hostname);
  } catch {
    validWebhookUrl = false;
  }
  const missing = [];
  if (!appId || !/^\d+$/.test(appId)) missing.push("GITHUB_APP_ID");
  if (!privateKeyValid) missing.push("GITHUB_APP_PRIVATE_KEY_PATH (valid PEM private key required)");
  if (!installationId || !/^\d+$/.test(installationId)) missing.push("GITHUB_APP_INSTALLATION_ID");
  if (!webhookSecret || webhookSecret.length < 32) missing.push("GITHUB_WEBHOOK_SECRET (at least 32 characters)");
  if (!validWebhookUrl) missing.push("GITHUB_WEBHOOK_URL (public HTTPS URL that forwards to /webhooks/github)");
  if (!auditSecret || Buffer.byteLength(auditSecret) < 32) missing.push("ASSURANCE_GATE_AUDIT_SECRET (at least 32 bytes)");
  return {
    appId,
    privateKey,
    installationId,
    webhookSecret,
    auditSecret,
    missing,
    ready: missing.length === 0,
    appSlug: process.env.GITHUB_APP_SLUG || "",
    webhookUrl: validWebhookUrl ? webhookUrl : ""
  };
}

function emptyStore() {
  return { repositories: [], receipts: [], deliveries: [] };
}

function readStore() {
  if (!fs.existsSync(STORE_FILE)) return emptyStore();
  const value = JSON.parse(fs.readFileSync(STORE_FILE, "utf8"));
  if (!value || !Array.isArray(value.repositories) || !Array.isArray(value.receipts) || !Array.isArray(value.deliveries)) {
    throw new Error("The Assurance Gate data store has an invalid format.");
  }
  return value;
}

function writeStore(store) {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  const temporary = `${STORE_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, JSON.stringify(store, null, 2), { mode: 0o600 });
  fs.renameSync(temporary, STORE_FILE);
}

function sendJson(response, status, value) {
  const body = JSON.stringify(value);
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff"
  });
  response.end(body);
}

async function readBody(request, limit = MAX_BODY_BYTES) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > limit) throw new HttpError(413, "Request body is too large.");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function readJsonBody(request) {
  if (!request.headers["content-type"]?.startsWith("application/json")) {
    throw new HttpError(415, "Content-Type must be application/json.");
  }
  try {
    return JSON.parse((await readBody(request)).toString("utf8"));
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, "Request body must contain valid JSON.");
  }
}

function createAppJwt(configuration) {
  const now = Math.floor(Date.now() / 1000);
  const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
  const unsigned = `${encode({ alg: "RS256", typ: "JWT" })}.${encode({ iat: now - 60, exp: now + 540, iss: configuration.appId })}`;
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(unsigned);
  return `${unsigned}.${signer.sign(configuration.privateKey, "base64url")}`;
}

async function githubRequest(urlPath, token, options = {}) {
  const response = await fetch(`https://api.github.com${urlPath}`, {
    method: options.method || "GET",
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "x-github-api-version": "2022-11-28",
      ...(options.body ? { "content-type": "application/json" } : {})
    },
    body: options.body ? JSON.stringify(options.body) : undefined,
    signal: AbortSignal.timeout(20_000)
  });
  const text = await response.text();
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { message: "GitHub returned an unreadable response." };
  }
  if (!response.ok) {
    const message = response.status === 404
      ? "GitHub could not find this repository for the installed App. Check that the App has access to it."
      : `GitHub API returned HTTP ${response.status}: ${data.message || "request failed"}`;
    throw new HttpError(response.status === 404 ? 404 : 502, message);
  }
  return data;
}

async function createInstallationToken(installationId) {
  const configuration = getConfiguration();
  if (!configuration.ready) throw new HttpError(503, "Configure the GitHub App and audit secrets before connecting repositories.");
  if (String(installationId) !== configuration.installationId) throw new HttpError(403, "The event or repository does not belong to the configured GitHub App installation.");
  const jwt = createAppJwt(configuration);
  const response = await fetch(`https://api.github.com/app/installations/${configuration.installationId}/access_tokens`, {
    method: "POST",
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${jwt}`,
      "content-type": "application/json",
      "x-github-api-version": "2022-11-28"
    },
    body: "{}",
    signal: AbortSignal.timeout(20_000)
  });
  const data = await response.json();
  if (!response.ok || !data.token) {
    throw new HttpError(502, `Could not create a GitHub App installation token: ${data.message || `HTTP ${response.status}`}`);
  }
  return data.token;
}

async function listInstallationRepositories(token) {
  const repositories = [];
  for (let page = 1; page <= 100; page++) {
    const result = await githubRequest(`/installation/repositories?per_page=100&page=${page}`, token);
    repositories.push(...(result.repositories || []));
    if (repositories.length >= result.total_count || !(result.repositories || []).length) return repositories;
  }
  throw new HttpError(502, "The GitHub App installation has too many repositories to list safely.");
}

function signReceipt(receipt, secret) {
  const signature = crypto.createHmac("sha256", secret).update(JSON.stringify(receipt)).digest("hex");
  return { ...receipt, signature: `hmac-sha256:${signature}` };
}

function isReceiptSignatureValid(receipt, secret) {
  const { signature, ...contents } = receipt;
  if (typeof signature !== "string" || !signature.startsWith("hmac-sha256:")) return false;
  const expected = Buffer.from(`hmac-sha256:${crypto.createHmac("sha256", secret).update(JSON.stringify(contents)).digest("hex")}`);
  const supplied = Buffer.from(signature);
  return expected.length === supplied.length && crypto.timingSafeEqual(expected, supplied);
}

function saveReceipt(receipt) {
  const configuration = getConfiguration();
  const store = readStore();
  const signed = signReceipt(receipt, configuration.auditSecret);
  store.receipts.unshift(signed);
  store.receipts = store.receipts.slice(0, 5000);
  writeStore(store);
  return signed;
}

function cleanPathSegment(value) {
  return encodeURIComponent(value);
}

async function githubPullRequestFiles(token, repository, number) {
  const files = [];
  for (let page = 1; page <= 30; page++) {
    const result = await githubRequest(`/repos/${cleanPathSegment(repository.owner)}/${cleanPathSegment(repository.name)}/pulls/${number}/files?per_page=100&page=${page}`, token);
    files.push(...result);
    if (result.length < 100) return files;
  }
  throw new Error(`Pull request has more than ${MAX_FILES_PER_PULL_REQUEST} changed files; evaluation stopped.`);
}

async function githubPullRequestReviews(token, repository, number) {
  const reviews = [];
  for (let page = 1; page <= 30; page++) {
    const result = await githubRequest(`/repos/${cleanPathSegment(repository.owner)}/${cleanPathSegment(repository.name)}/pulls/${number}/reviews?per_page=100&page=${page}`, token);
    reviews.push(...result);
    if (result.length < 100) return reviews;
  }
  throw new Error("Pull request has too many reviews to evaluate safely.");
}

async function readRepositoryFile(token, repository, filename, ref) {
  const encodedPath = filename.split("/").map(cleanPathSegment).join("/");
  try {
    const result = await githubRequest(`/repos/${cleanPathSegment(repository.owner)}/${cleanPathSegment(repository.name)}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`, token);
    if (result.type !== "file" || result.encoding !== "base64" || typeof result.content !== "string") {
      throw new Error(`GitHub did not return ${filename} as a readable file.`);
    }
    return Buffer.from(result.content.replace(/\s/g, ""), "base64").toString("utf8");
  } catch (error) {
    if (error.status === 404) return null;
    throw error;
  }
}

async function dependencyChanges(token, repository, pullRequest, files) {
  const changedNames = new Map();
  const unsupported = [];
  const approvedRegistries = new Set(["registry.npmjs.org", ...String(process.env.ASSURANCE_GATE_APPROVED_REGISTRIES || "")
    .split(",")
    .map(item => item.trim().toLowerCase())
    .filter(Boolean)]);
  const relevant = files.filter(file => file.status !== "removed");

  for (const file of relevant) {
    const basename = path.posix.basename(file.filename);
    const isManifest = isSupportedManifest(basename);
    if (!isManifest) {
      if (isUnsupportedManifest(basename) || /\b(?:package|dependenc|requirements|lock|cargo|go\.mod|pom\.xml|gemfile)\b/i.test(basename)) unsupported.push(file.filename);
      continue;
    }

    const [baseText, headText] = await Promise.all([
      readRepositoryFile(token, repository, file.filename, pullRequest.base.sha),
      readRepositoryFile(token, repository, file.filename, pullRequest.head.sha)
    ]);
    let before;
    let after;
    try {
      before = baseText ? packageNamesFromManifest(basename, baseText) : [];
      after = headText ? packageNamesFromManifest(basename, headText) : [];
    } catch (error) {
      if (error.message.includes("Direct URL and directive")) {
        unsupported.push(file.filename);
        continue;
      }
      throw new Error(`Could not parse dependency manifest ${file.filename}; policy evaluation stopped.`);
    }
    const previous = new Map(before.map(item => [item.name.toLowerCase(), `${item.version}\0${item.source || ""}\0${item.integrity || ""}`]));
    for (const item of after) {
      const currentVersion = `${item.version}\0${item.source || ""}\0${item.integrity || ""}`;
      if (previous.get(item.name.toLowerCase()) !== currentVersion) {
        if (item.source) {
          let registry;
          try {
            registry = new URL(item.source.replace(/^git\+/i, "")).hostname.toLowerCase();
          } catch {
            unsupported.push(file.filename);
            continue;
          }
          if (!approvedRegistries.has(registry)) {
            unsupported.push(file.filename);
            continue;
          }
        }
        changedNames.set(`${item.ecosystem}:${item.name.toLowerCase()}`, { ...item, file: file.filename });
      }
    }
  }
  return { added: [...changedNames.values()], unsupported: [...new Set(unsupported)] };
}

function currentApprovedPackages() {
  return new Set(String(process.env.ASSURANCE_GATE_APPROVED_PACKAGES || "")
    .split(",")
    .map(item => item.trim().toLowerCase())
    .filter(Boolean));
}

function checkOutput(report) {
  const text = report.checks.map(item => `### ${item.name}: ${item.conclusion}\n${item.summary}${item.findings.length ? `\n${item.findings.map(finding => `- ${finding.file ? `${finding.file}: ` : ""}${finding.detail}`).join("\n")}` : ""}`).join("\n\n");
  const annotations = report.findings.filter(item => item.file).slice(0, 50).map(item => ({
    path: item.file,
    start_line: item.line || 1,
    end_line: item.line || 1,
    annotation_level: "failure",
    message: item.detail
  }));
  return {
    title: report.conclusion === "success" ? "Assurance Gate policy passed" : "Assurance Gate policy failed",
    summary: `${report.checks.filter(item => item.conclusion === "success").length}/${report.checks.length} policy checks passed.`,
    text: text.slice(0, 60_000),
    annotations
  };
}

async function createCheckRun(token, repository, headSha, receiptId) {
  return githubRequest(`/repos/${cleanPathSegment(repository.owner)}/${cleanPathSegment(repository.name)}/check-runs`, token, {
    method: "POST",
    body: {
      name: "Assurance Gate / policy",
      head_sha: headSha,
      external_id: receiptId,
      status: "in_progress",
      output: { title: "Policy evaluation running", summary: "Assurance Gate is evaluating this pull request." }
    }
  });
}

async function completeCheckRun(token, repository, checkRunId, report) {
  return githubRequest(`/repos/${cleanPathSegment(repository.owner)}/${cleanPathSegment(repository.name)}/check-runs/${checkRunId}`, token, {
    method: "PATCH",
    body: {
      status: "completed",
      conclusion: report.conclusion,
      completed_at: new Date().toISOString(),
      output: checkOutput(report)
    }
  });
}

function parseRepositoryName(fullName) {
  const [owner, name] = String(fullName || "").split("/");
  if (!owner || !name || !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(owner) || !/^[A-Za-z0-9_.-]{1,100}$/.test(name)) {
    throw new HttpError(400, "Invalid GitHub repository name.");
  }
  return { owner, name };
}

function makeErrorReport(message) {
  const finding = { rule: "evaluation_service", file: null, detail: message };
  return {
    conclusion: "failure",
    checks: [{ name: "Evaluation service", conclusion: "failure", summary: message, findings: [finding] }],
    findings: [finding]
  };
}

async function processPullRequest(repositoryRecord, payload, deliveryId) {
  const pullRequest = payload.pull_request;
  const number = pullRequest.number;
  const commitSha = pullRequest.head.sha;
  const repository = parseRepositoryName(repositoryRecord.fullName);
  const receiptId = crypto.randomUUID();
  let token;
  let checkRun;
  let report;

  try {
    token = await createInstallationToken(payload.installation.id);
    checkRun = await createCheckRun(token, repository, commitSha, receiptId);
    const [files, reviews] = await Promise.all([
      githubPullRequestFiles(token, repository, number),
      githubPullRequestReviews(token, repository, number)
    ]);
    if (files.length >= MAX_FILES_PER_PULL_REQUEST) throw new Error("Pull request reached the changed-file evaluation limit; evaluation stopped.");
    const packages = await dependencyChanges(token, repository, pullRequest, files);
    report = evaluatePolicy({
      files,
      reviews,
      author: pullRequest.user?.login,
      packageChanges: packages,
      approvedPackages: currentApprovedPackages()
    });
    await completeCheckRun(token, repository, checkRun.id, report);
  } catch (error) {
    console.error(`Policy evaluation failed for ${repositoryRecord.fullName}#${number}.`, error.message);
    report = makeErrorReport("Assurance Gate could not complete policy evaluation. Check the service logs and retry the pull request check.");
    if (token && checkRun?.id) {
      try {
        await completeCheckRun(token, repository, checkRun.id, report);
      } catch (updateError) {
        console.error(`Could not publish the failure check for ${repositoryRecord.fullName}#${number}.`, updateError.message);
      }
    }
  }

  const receipt = {
    id: receiptId,
    deliveryId,
    recordedAt: new Date().toISOString(),
    repository: repositoryRecord.fullName,
    repositoryId: repositoryRecord.id,
    pullRequest: { number, title: pullRequest.title, url: pullRequest.html_url, author: pullRequest.user?.login || "unknown" },
    commitSha,
    policy: repositoryRecord.policy,
    conclusion: report.conclusion,
    checkRunId: checkRun?.id || null,
    checks: report.checks,
    findings: report.findings
  };
  saveReceipt(receipt);
}

function webhookSignatureMatches(rawBody, signature, secret) {
  if (typeof signature !== "string" || !/^sha256=[a-f0-9]{64}$/i.test(signature)) return false;
  const expected = Buffer.from(`sha256=${crypto.createHmac("sha256", secret).update(rawBody).digest("hex")}`);
  const supplied = Buffer.from(signature);
  return expected.length === supplied.length && crypto.timingSafeEqual(expected, supplied);
}

function isLoopback(request) {
  const address = request.socket.remoteAddress || "";
  return address === "127.0.0.1" || address === "::1" || address === "::ffff:127.0.0.1";
}

async function handleAdminRequest(request, response) {
  const url = new URL(request.url, "http://localhost");
  const allowedHost = /^(?:localhost|127\.0\.0\.1)(?::\d+)?$/i.test(request.headers.host || "");
  if (!allowedHost || (url.pathname.startsWith("/api/") && !isLoopback(request))) {
    sendJson(response, 403, { error: "Assurance Gate admin APIs are restricted to localhost." });
    return;
  }
  try {
    if (request.method === "GET" && url.pathname === "/api/status") {
      const configuration = getConfiguration();
      sendJson(response, 200, {
        configured: configuration.ready,
        missing: configuration.missing,
        appSlug: configuration.appSlug,
        installationId: configuration.installationId || null,
        installUrl: configuration.appSlug ? `https://github.com/apps/${encodeURIComponent(configuration.appSlug)}/installations/new` : null,
        webhookUrl: configuration.webhookUrl || "Not configured — set GITHUB_WEBHOOK_URL to the public HTTPS URL that forwards to /webhooks/github.",
        repositoryCount: readStore().repositories.length
      });
      return;
    }

    if (request.method === "GET" && url.pathname === "/api/github/repositories") {
      const configuration = getConfiguration();
      if (!configuration.ready) throw new HttpError(503, "GitHub App is not configured. See the integration setup instructions.");
      const token = await createInstallationToken(configuration.installationId);
      const repositories = await listInstallationRepositories(token);
      sendJson(response, 200, { repositories: repositories.map(repo => ({
        id: repo.id,
        fullName: repo.full_name,
        defaultBranch: repo.default_branch,
        private: Boolean(repo.private)
      })) });
      return;
    }

    if (request.method === "GET" && url.pathname === "/api/repositories") {
      sendJson(response, 200, { repositories: readStore().repositories });
      return;
    }

    if (request.method === "POST" && url.pathname === "/api/repositories") {
      const configuration = getConfiguration();
      if (!configuration.ready) throw new HttpError(503, "GitHub App is not configured. See the integration setup instructions.");
      const body = await readJsonBody(request);
      const repositoryId = Number(body.repositoryId);
      if (!Number.isSafeInteger(repositoryId) || repositoryId <= 0) throw new HttpError(400, "Choose a repository available to the installed GitHub App.");
      if (!Object.hasOwn(POLICY_PRESETS, body.policy)) throw new HttpError(400, "Choose a supported policy.");
      const token = await createInstallationToken(configuration.installationId);
      const installed = await listInstallationRepositories(token);
      const repo = installed.find(item => item.id === repositoryId);
      if (!repo) throw new HttpError(403, "This repository is not available to the configured GitHub App installation.");
      const store = readStore();
      if (store.repositories.some(item => item.id === repo.id)) throw new HttpError(409, "Repository is already monitored.");
      const record = {
        id: repo.id,
        fullName: repo.full_name,
        defaultBranch: repo.default_branch,
        private: Boolean(repo.private),
        policy: body.policy,
        addedAt: new Date().toISOString()
      };
      store.repositories.unshift(record);
      writeStore(store);
      sendJson(response, 201, { repository: record });
      return;
    }

    const removeMatch = url.pathname.match(/^\/api\/repositories\/(\d+)$/);
    if (request.method === "DELETE" && removeMatch) {
      const store = readStore();
      const id = Number(removeMatch[1]);
      const remaining = store.repositories.filter(repo => repo.id !== id);
      if (remaining.length === store.repositories.length) throw new HttpError(404, "Monitored repository was not found.");
      store.repositories = remaining;
      writeStore(store);
      sendJson(response, 200, { removed: id });
      return;
    }

    if (request.method === "GET" && url.pathname === "/api/receipts") {
      const store = readStore();
      const repository = url.searchParams.get("repository");
      const auditSecret = getConfiguration().auditSecret;
      const receipts = store.receipts
        .filter(receipt => !repository || receipt.repository === repository)
        .slice(0, 500)
        .map(receipt => ({ ...receipt, signatureValid: Boolean(auditSecret) && isReceiptSignatureValid(receipt, auditSecret) }));
      sendJson(response, 200, { receipts });
      return;
    }

    if (url.pathname.startsWith("/api/")) throw new HttpError(404, "API route not found.");
    if (request.method !== "GET" && request.method !== "HEAD") throw new HttpError(405, "Method not allowed.");
    serveStatic(request, response, url.pathname);
  } catch (error) {
    const status = error instanceof HttpError ? error.status : 500;
    if (status === 500) console.error("Assurance Gate request failed.", error);
    sendJson(response, status, { error: error.message || "Unexpected server error." });
  }
}

function serveStatic(request, response, pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    throw new HttpError(400, "Invalid request path.");
  }
  const filename = decoded === "/" ? "index.html" : decoded.slice(1);
  if (!SUPPORTED_STATIC_FILES.has(filename)) throw new HttpError(404, "Not found.");
  const file = path.join(ROOT, filename);
  const content = fs.readFileSync(file);
  const types = { "index.html": "text/html; charset=utf-8", "styles.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8" };
  response.writeHead(200, {
    "content-type": types[filename],
    "content-length": content.length,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'"
  });
  response.end(request.method === "HEAD" ? undefined : content);
}

function recordDelivery(deliveryId) {
  const store = readStore();
  if (!store.deliveries.includes(deliveryId)) store.deliveries.push(deliveryId);
  store.deliveries = store.deliveries.slice(-5000);
  writeStore(store);
}

function createWebhookHandler(processEvent = processPullRequest) {
  // Deliveries being processed right now. A delivery ID is written to the store
  // only after processing finishes and its receipt is saved, so this set stops a
  // redelivery that arrives in the meantime from being processed twice.
  const inFlightDeliveries = new Set();
  return async function handleWebhookRequest(request, response) {
  const configuration = getConfiguration();
  if (request.method !== "POST" || request.url !== "/webhooks/github") {
    sendJson(response, 404, { error: "Not found." });
    return;
  }
  if (!configuration.ready) {
    sendJson(response, 503, { error: "GitHub App and receipt-signing secrets are not configured." });
    return;
  }
  try {
    const rawBody = await readBody(request);
    if (!webhookSignatureMatches(rawBody, request.headers["x-hub-signature-256"], configuration.webhookSecret)) {
      sendJson(response, 401, { error: "Invalid GitHub webhook signature." });
      return;
    }
    let payload;
    try {
      payload = JSON.parse(rawBody.toString("utf8"));
    } catch {
      throw new HttpError(400, "Webhook payload must be valid JSON.");
    }
    const deliveryId = request.headers["x-github-delivery"];
    const event = request.headers["x-github-event"];
    if (typeof deliveryId !== "string" || deliveryId.length > 100) throw new HttpError(400, "Missing or invalid GitHub delivery ID.");
    const store = readStore();
    if (store.deliveries.includes(deliveryId) || inFlightDeliveries.has(deliveryId)) {
      sendJson(response, 202, { accepted: true, duplicate: true });
      return;
    }

    const supportedEvent = event === "pull_request"
      ? ["opened", "synchronize", "reopened", "ready_for_review", "review_requested", "edited"].includes(payload.action)
      : event === "pull_request_review" && ["submitted", "edited", "dismissed"].includes(payload.action);
    const repositoryId = payload.repository?.id;
    const repository = store.repositories.find(item => item.id === repositoryId);
    if (!supportedEvent || !repository || String(payload.installation?.id) !== configuration.installationId || !payload.pull_request?.number) {
      sendJson(response, 202, { accepted: true, processed: false });
      return;
    }

    inFlightDeliveries.add(deliveryId);
    sendJson(response, 202, { accepted: true, processed: true });
    return new Promise(resolve => setImmediate(resolve))
      .then(() => processEvent(repository, payload, deliveryId))
      .then(() => recordDelivery(deliveryId))
      .catch(error => {
        console.error(`Could not process GitHub delivery ${deliveryId}; it was not recorded, so a redelivery will be processed.`, error);
      })
      .finally(() => inFlightDeliveries.delete(deliveryId));
  } catch (error) {
    const status = error instanceof HttpError ? error.status : 500;
    if (status === 500) console.error("GitHub webhook processing failed.", error);
    sendJson(response, status, { error: error.message || "Unexpected webhook error." });
  }
  };
}

function createServer(handler) {
  return http.createServer((request, response) => {
    Promise.resolve(handler(request, response)).catch(error => {
      console.error("Unhandled HTTP handler error.", error);
      if (!response.headersSent) sendJson(response, 500, { error: "Unexpected server error." });
      else response.destroy();
    });
  });
}

if (require.main === module) {
  const adminPort = Number(process.env.PORT || 8000);
  const webhookPort = Number(process.env.WEBHOOK_PORT || 8001);
  const adminServer = createServer(handleAdminRequest);
  const webhookServer = createServer(createWebhookHandler());
  adminServer.listen(adminPort, "127.0.0.1", () => console.log(`Assurance Gate dashboard: http://127.0.0.1:${adminPort}`));
  webhookServer.listen(webhookPort, "127.0.0.1", () => console.log(`GitHub webhook receiver: http://127.0.0.1:${webhookPort}/webhooks/github`));
  const shutdown = () => {
    adminServer.close();
    webhookServer.close();
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

module.exports = {
  checkOutput,
  createAppJwt,
  createInstallationToken,
  createServer,
  createWebhookHandler,
  getConfiguration,
  isReceiptSignatureValid,
  signReceipt,
  webhookSignatureMatches
};
