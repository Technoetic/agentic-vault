'use strict';

// What is special to this repository. release.cjs does the rest. See docs/releasing.md.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const version = text => JSON.parse(text).version;
const TOOL = path.join(__dirname, '../../scripts/release_receipt.py');
const LINK = /\/(?:releases|verification)\/v(\d+\.\d+\.\d+)\.md/g;

// What the receipt of the last release made by hand has to share with a rebuild of the same tag.
// The rest of that file was written by the maintainer: local test runs, the review and CI of the tag.
const SHARED = ['schema', 'version', 'tag', 'commit', 'source_commit', 'candidate_commit', 'tree_sha', 'baseline_commit', 'zip_sha256', 'checker_sha256'];
function sameFacts(built, published) {
  const [made, live] = [built, published].map(bytes => JSON.parse(String(bytes)));
  const facts = receipt => JSON.stringify([SHARED.map(key => receipt[key]), receipt.rebuild_spec.argv, receipt.rebuild_spec.expected_sha256,
    receipt.archive_check.l1.status, receipt.archive_check.l2.status, receipt.archive_check.l2.counts, receipt.certificate.result_sha256]);
  if (facts(made) !== facts(live)) throw new Error('verification.json states other facts about the commit, the ZIP or the certificate');
  return 'the commit, tree, ZIP, rebuild and certificate facts are the same, and the rest was written by hand';
}

function sameZipLine(built, published) {
  const zip = bytes => String(bytes).split('\n').filter(line => line.endsWith('.zip')).join();
  if (!zip(built) || zip(built) !== zip(published)) throw new Error('SHA256SUMS lists another ZIP');
  return 'the ZIP line is the same, and the other line is the hash of verification.json';
}

module.exports = {
  branch: 'master',
  versionFile: '.claude-plugin/plugin.json',
  readVersion: version,
  versions: (read, all) => ({
    '.claude-plugin/marketplace.json': JSON.parse(read('.claude-plugin/marketplace.json')).plugins[0].version,
    '.codex-plugin/plugin.json': version(read('.codex-plugin/plugin.json')),
    'antigravity/plugin.json': version(read('antigravity/plugin.json')),
    'vault_healthcheck.py': all('skills/agentic-vault/scripts/vault_healthcheck.py', /^(?:# agentic-vault:healthcheck engine=|ENGINE_VERSION = ")(\d+\.\d+\.\d+)/gm),
    'vault_mcp_server.py': all('skills/agentic-vault/scripts/vault_mcp_server.py', /^SERVER_VERSION = "(.+)"$/gm),
    'README.md release and verification links': all('README.md', LINK),
    'README.md install refs': all('README.md', /(?:--ref |\/tree\/|\/releases\/tag\/)v(\d+\.\d+\.\d+)/g),
    'SECURITY.md': all('SECURITY.md', /^\| (\S+) \(latest\) \|/gm),
  }),
  checks: [{ workflow: 'tests.yml' }, { workflow: 'antigravity-verify.yml', mayBeSkipped: ['Antigravity live API-key E2E / ${{ matrix.os }}'] }],
  wait: 330, // minutes, restarts included; a job may take 6 hours at most
  restarts: 15, // of a run whose macOS jobs got no machine: GitHub gave up on them after 15 to 90 minutes
  recordsChecks: true,
  keepsTags: true, // the rule release-tags-immutable forbids moving and deleting v* tags
  titleInBody: true,
  // Stops a version without a recorded PASS of exactly these files.
  gate({ root, version: v, run }) {
    try {
      run('python3', [TOOL, 'review', '--repo', root, '--version', v]);
    } catch {
      throw new Error(`v${v} is not released: docs/verification/v${v}-review.json does not record a passed independent review of exactly these files. The reason is in the log.`);
    }
  },
  assets: v => [`agentic-vault-${v}.zip`, 'SHA256SUMS', 'verification.json'],
  build({ root, out, version: v, run, facts }) {
    const checks = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'av-checks-')), 'checks.json');
    if (facts) fs.writeFileSync(checks, JSON.stringify(facts));
    process.stdout.write(run('python3', [TOOL, 'build', '--repo', root, '--version', v, '--out', out, ...(facts ? ['--checks', checks] : [])]));
  },
  baseline: { tag: 'v0.84.0', differs: { 'verification.json': sameFacts, SHA256SUMS: sameZipLine } },
};
