const SOURCE_FILE = /\.(?:c|cc|cpp|cs|go|h|java|js|jsx|kt|m|php|py|rb|rs|scala|sh|sql|swift|ts|tsx|vue|yaml|yml|json|toml|xml|gradle|properties)$/i;
const TEST_FILE = /(?:^|\/)(?:test|tests|__tests__)(?:\/|$)|(?:^|\.)(?:test|spec)\.[^.]+$/i;
const SECRET_PATTERNS = [
  /\bAKIA[0-9A-Z]{16}\b/,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  /^\+\s*[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY)[A-Z0-9_]*\s*[:=]\s*["'][^"']{8,}["']/i
];
const UNSUPPORTED_MANIFESTS = /^(?:pyproject\.toml|Pipfile|Pipfile\.lock|poetry\.lock|go\.mod|go\.sum|Cargo\.toml|Cargo\.lock|pom\.xml|build\.gradle(?:\.kts)?|Gemfile(?:\.lock)?|composer\.json)$/i;

const ASSERTION_CALL = /\b(?:expect|assert(?:\.[A-Za-z]+)*|assertThat)\s*\(/;

// Walks a unified diff and yields each added or removed line with its line number
// in the new file. A removed line has no new-file line, so it is placed on the
// new-file line just before it (or line 1), which always exists for annotations.
function changedLines(patch) {
  if (!patch) return [];
  const changes = [];
  let newLine = 1;
  for (const text of patch.split("\n")) {
    const hunk = text.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) {
      newLine = Number(hunk[1]);
    } else if (text.startsWith("+") && !text.startsWith("+++")) {
      changes.push({ kind: "added", text, line: newLine });
      newLine += 1;
    } else if (text.startsWith("-") && !text.startsWith("---")) {
      changes.push({ kind: "removed", text, line: Math.max(1, newLine - 1) });
    } else if (!text.startsWith("\\")) {
      newLine += 1;
    }
  }
  return changes;
}

function check(name, passed, summary, findings = []) {
  return { name, conclusion: passed ? "success" : "failure", summary, findings };
}

function evaluatePolicy({ files, reviews, author, packageChanges, approvedPackages }) {
  const findings = [];
  const coverageFindings = files
    .filter(file => !file.patch && SOURCE_FILE.test(file.filename))
    .map(file => ({ rule: "diff_coverage", file: file.filename, detail: "GitHub did not provide a text diff; policy evaluation cannot verify this file." }));
  const secretFindings = [];
  const integrityFindings = [];

  for (const file of files) {
    const isTestFile = TEST_FILE.test(file.filename);
    for (const change of changedLines(file.patch)) {
      if (change.kind === "added") {
        if (SECRET_PATTERNS.some(pattern => pattern.test(change.text))) {
          secretFindings.push({ rule: "secret_detection", file: file.filename, line: change.line, detail: "A possible credential was detected in an added line. Secret values are not included in this report." });
        }
        if (isTestFile && /\.(?:skip|only)\s*\(/i.test(change.text)) {
          integrityFindings.push({ rule: "test_integrity", file: file.filename, line: change.line, detail: "A test was changed to use a skip/only modifier." });
        }
      } else if (isTestFile && ASSERTION_CALL.test(change.text)) {
        integrityFindings.push({ rule: "test_integrity", file: file.filename, line: change.line, detail: "An assertion was removed from a test." });
      }
    }
  }

  const packageFindings = (packageChanges?.added || [])
    .filter(item => !approvedPackages.has(`${item.ecosystem}:${item.name}`.toLowerCase()))
    .map(item => ({ rule: "package_provenance", file: item.file, detail: `New or changed ${item.ecosystem} package "${item.name}" is not on the approved package list.` }));
  const unsupportedPackageFindings = (packageChanges?.unsupported || []).map(item => ({
    rule: "package_provenance",
    file: item,
    detail: "This dependency format is not automatically verified; review it before merging."
  }));
  const approvalFindings = hasHumanApproval(reviews, author)
    ? []
    : [{ rule: "human_approval", file: null, detail: "No non-author GitHub review approval is present." }];

  findings.push(...coverageFindings, ...secretFindings, ...integrityFindings, ...packageFindings, ...unsupportedPackageFindings, ...approvalFindings);
  const checks = [
    check("Diff coverage", coverageFindings.length === 0, coverageFindings.length ? "One or more changed source files have no reviewable diff." : "All changed source files have a reviewable diff.", coverageFindings),
    check("Secret detection", secretFindings.length === 0, secretFindings.length ? "Potential credentials were found in added lines." : "No known credential patterns were found in added lines.", secretFindings),
    check("Package provenance", packageFindings.length === 0 && unsupportedPackageFindings.length === 0, packageFindings.length || unsupportedPackageFindings.length ? "Dependency changes need approval or manual review." : "Changed dependency manifests contain no unapproved package changes.", [...packageFindings, ...unsupportedPackageFindings]),
    check("Test integrity", integrityFindings.length === 0, integrityFindings.length ? "Potentially weakened tests were detected." : "No skipped tests or removed assertions were detected.", integrityFindings),
    check("Human approval", approvalFindings.length === 0, approvalFindings.length ? "A non-author review approval is required." : "A non-author review approval is present.", approvalFindings)
  ];

  return { conclusion: checks.every(item => item.conclusion === "success") ? "success" : "failure", checks, findings };
}

function hasHumanApproval(reviews, author) {
  const latestByReviewer = new Map();
  for (const review of reviews) {
    if (!review.user?.login || review.user.login.toLowerCase() === String(author || "").toLowerCase()) continue;
    const previous = latestByReviewer.get(review.user.login);
    if (!previous || String(review.submitted_at || "") >= String(previous.submitted_at || "")) {
      latestByReviewer.set(review.user.login, review);
    }
  }
  return [...latestByReviewer.values()].some(review => review.state === "APPROVED");
}

function isSupportedManifest(filename) {
  return filename === "package.json"
    || /^(?:package-lock\.json|npm-shrinkwrap\.json)$/i.test(filename)
    || /^requirements(?:[-_.][^/]*)?\.txt$/i.test(filename);
}

function isUnsupportedManifest(filename) {
  return UNSUPPORTED_MANIFESTS.test(filename);
}

function packageNamesFromManifest(filename, content) {
  if (filename === "package.json") {
    const manifest = JSON.parse(content);
    return ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]
      .flatMap(section => Object.keys(manifest[section] || {}).map(name => {
        const version = manifest[section][name];
        return { ecosystem: "npm", name, version, source: /^[A-Za-z][A-Za-z0-9+.-]*:/.test(version) ? version : null };
      }));
  }
  if (/^(?:package-lock\.json|npm-shrinkwrap\.json)$/i.test(filename)) {
    const lockfile = JSON.parse(content);
    if (lockfile.packages && typeof lockfile.packages === "object") {
      return Object.entries(lockfile.packages)
        .filter(([location, item]) => location && item?.version)
        .map(([location, item]) => {
          const packageMarker = "node_modules/";
          const packageIndex = location.lastIndexOf(packageMarker);
          const name = item.name || (packageIndex >= 0 ? location.slice(packageIndex + packageMarker.length) : "");
          return name ? { ecosystem: "npm", name, version: item.version, source: item.resolved || null, integrity: item.integrity || null } : null;
        })
        .filter(Boolean);
    }
    const dependencies = [];
    function collect(items) {
      for (const [name, item] of Object.entries(items || {})) {
        if (item?.version) dependencies.push({ ecosystem: "npm", name, version: item.version, source: item.resolved || null, integrity: item.integrity || null });
        collect(item?.dependencies);
      }
    }
    collect(lockfile.dependencies);
    return dependencies;
  }
  return content.split(/\r?\n/)
    .map(line => line.replace(/\s+#.*$/, "").trim())
    .filter(line => line && !line.startsWith("#"))
    .map(line => {
      if (line.startsWith("-") || /\s@\s*(?:https?|git\+|file:)/i.test(line) || /^(?:https?|git\+|file:)/i.test(line)) {
        throw new Error("Direct URL and directive requirements need manual review.");
      }
      const match = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:===|==|~=|!=|>=|<=|>|<)?\s*([^\s;]*)/);
      return match ? { ecosystem: "pip", name: match[1].toLowerCase(), version: match[2] } : null;
    })
    .filter(Boolean);
}

module.exports = {
  evaluatePolicy,
  isSupportedManifest,
  isUnsupportedManifest,
  packageNamesFromManifest
};
