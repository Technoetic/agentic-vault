#!/usr/bin/env node
'use strict';

// Publishes a version when it reaches the default branch. Used by .github/workflows/release.yml.
// This file and release.test.cjs are the same in every Technoetic repository that has them:
// what is special to a repository belongs in recipe.cjs. How to release: docs/releasing.md.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { setTimeout: sleep } = require('node:timers/promises');

const ROOT = path.resolve(__dirname, '../..');
const BOT = { name: 'github-actions[bot]', email: '41898282+github-actions[bot]@users.noreply.github.com' };
const TYPES = { '.zip': 'application/zip', '.html': 'text/html; charset=utf-8', '.json': 'application/json', '.tgz': 'application/gzip' };
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const git = (args, cwd = ROOT) => execFileSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 64 << 20 }).trim();

// Runs a build command for a recipe. git archive writes local time into a ZIP, so the zone is fixed.
// The tokens of the job are left out of its environment.
function run(cwd, command, args, env = {}) {
  const { GITHUB_TOKEN, GH_TOKEN, ...rest } = process.env;
  return execFileSync(command, args, { cwd, env: { ...rest, TZ: 'UTC0', ...env }, maxBuffer: 64 << 20, stdio: ['ignore', 'pipe', 'inherit'] });
}

function requireVersion(version) {
  if (!/^(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}$/.test(version)) throw new Error(`Unsupported release version: ${version}`);
  return version;
}

// The first line of the notes is the title. With titleInBody the notes are the release text as they are,
// and otherwise the text starts after the title.
function describe(recipe, version, notes) {
  const tag = `v${requireVersion(version)}`;
  const [first, ...rest] = notes.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').split('\n');
  const title = /^# \S/.test(first) ? first.slice(2).replace(/`/g, '').trim() : '';
  // The version as a whole word: not 19.8.7, 9.8.71, 1.9.8.7 or 9.8.7-beta.
  if (!new RegExp(`(?<![\\d.])${version.replaceAll('.', '\\.')}(?![\\w-]|\\.\\d)`).test(title)) throw new Error(`docs/releases/${tag}.md has to start with "# " and a title that names ${version}`);
  const body = recipe.titleInBody ? [first, ...rest].join('\n') : rest.join('\n').trim() + '\n';
  if (!body.replace(first, '').trim()) throw new Error(`docs/releases/${tag}.md has no text after the title`);
  if ([...body].length > 125000) throw new Error(`docs/releases/${tag}.md is longer than the 125000 characters GitHub accepts`);
  return { version, tag, title, body };
}

const currentVersion = (recipe, root = ROOT) => requireVersion(recipe.readVersion(fs.readFileSync(path.join(root, recipe.versionFile), 'utf8')));

// Every place that states the version has to agree. versions(read, all) gives { place: version }, where
// all(name, pattern) is what the first group of a global pattern matches in a file, each value once.
function requireSameVersion(recipe, root, version) {
  const read = name => fs.readFileSync(path.join(root, name), 'utf8');
  const all = (name, pattern) => [...new Set([...read(name).matchAll(pattern)].map(match => match[1]))].join(' and ') || 'none';
  const found = recipe.versions(read, all);
  const wrong = Object.entries(found).filter(([, value]) => value !== version).map(([place, value]) => `${place} has ${value}`);
  if (wrong.length) throw new Error(`${recipe.versionFile} has ${version}, but ${wrong.join(', ')}`);
}

function readRelease(recipe, root = ROOT) {
  const version = currentVersion(recipe, root);
  requireSameVersion(recipe, root, version);
  const notes = `docs/releases/v${version}.md`;
  if (!fs.existsSync(path.join(root, notes))) throw new Error(`Missing release notes: ${notes}`);
  return describe(recipe, version, fs.readFileSync(path.join(root, notes), 'utf8'));
}

// recipe.gate throws when a version may not go out, for example because a review is not on record.
const requireGate = (recipe, root, version) => recipe.gate?.({ root, version, run: (...args) => run(root, ...args) });

function build(recipe, root, version, out, facts) {
  fs.mkdirSync(out, { recursive: true });
  recipe.build({ root, version, out, run: (...args) => run(root, ...args), sha256, facts });
  const made = fs.readdirSync(out).sort().join();
  if (made !== [...recipe.assets(version)].sort().join()) throw new Error(`Unexpected release files: ${made || 'none'}`);
}

const readAssets = (recipe, dir, version) => recipe.assets(version).map(name => ({ name, bytes: fs.readFileSync(path.join(dir, name)) }));
const listing = assets => assets.map(({ name, bytes }) => `${sha256(bytes)}  ${name}`).join('\n') || 'No attached files';

function github({ token, repo, api = 'https://api.github.com', fetch = globalThis.fetch, pause = 2000 }) {
  // GET, PATCH and DELETE can be repeated safely. A POST that fails is left to the next run.
  return async function call(method, url, { json, bytes, type, raw, allow404 } = {}) {
    const headers = { Accept: raw ? 'application/octet-stream' : 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'technoetic-release' };
    if (token) headers.Authorization = `Bearer ${token}`;
    if (json || bytes) headers['Content-Type'] = type || 'application/json';
    for (let attempt = 1; ; attempt++) {
      let error;
      try {
        const res = await fetch(url.startsWith('https://') ? url : `${api}/repos/${repo}${url}`,
          { method, headers, body: bytes || (json && JSON.stringify(json)), signal: AbortSignal.timeout(300000) });
        if (res.ok) return raw ? Buffer.from(await res.arrayBuffer()) : res.status === 204 ? null : await res.json();
        if (res.status === 404 && allow404) return null;
        error = new Error(`${method} ${url} returned HTTP ${res.status}: ${(await res.text()).replace(/\s+/g, ' ').slice(0, 300)}`);
        error.final = res.status < 500 && res.status !== 429;
      } catch (cause) {
        error = new Error(`${method} ${url} failed: ${cause.message}`);
      }
      if (error.final || method === 'POST' || attempt === 4) throw error;
      await sleep(pause * attempt);
    }
  };
}

async function readTag(call, tag) {
  const ref = await call('GET', `/git/ref/tags/${tag}`, { allow404: true });
  if (!ref) return null;
  if (ref.object.type !== 'tag') return { id: ref.object.sha, commit: ref.object.sha };
  const { object, message, tagger } = await call('GET', `/git/tags/${ref.object.sha}`);
  return { id: ref.object.sha, commit: object.sha, message: message.trim(), tagger: tagger?.name };
}

// published: nothing to do. absent: a new version. leftover: a run of this commit died between the tag and publishing.
async function inspect(call, release, commit) {
  if (await call('GET', `/releases/tags/${release.tag}`, { allow404: true })) return { state: 'published' };
  const tag = await readTag(call, release.tag);
  if (!tag) return { state: 'absent' };
  if (tag.commit === commit && tag.message === release.title && tag.tagger === BOT.name) return { state: 'leftover', id: tag.id };
  throw new Error(`Tag ${release.tag} exists on ${tag.commit} without a published release, and this workflow did not make it for ${commit}. ` +
    'See docs/releasing.md before touching the tag.');
}

// GitHub cancels a job that waited in vain for a machine. Such a job has no runner and no steps, and GitHub says so in
// an annotation. A job that ran, or that a person cancelled, is not one of these.
async function neverStarted(call, job) {
  if (job.conclusion !== 'cancelled' || job.runner_id || job.runner_name || job.steps?.length) return false;
  return (await call('GET', `/check-runs/${job.id}/annotations?per_page=100`)).some(({ message }) => /^The job was not acquired by Runner\b/.test(message));
}

// Every workflow in recipe.checks has to have passed on a push of exactly this commit to the default branch.
// Its jobs may only be skipped when the recipe names them. Returns what was seen.
// With restarts, a run is started again, that many times at most, when every job that did not pass never got a machine.
// A job that ran and failed stops the release as soon as its run has ended. The jobs that passed are not run again.
async function requireChecks(call, recipe, commit, { wait = recipe.wait * 60000, pause = 30000, restarts = 0, log = console.log } = {}) {
  const end = Date.now() + wait;
  const states = recipe.checks.map(check => ({ mayBeSkipped: [], ...check, restarted: 0, attempt: 0 }));

  async function look(state) {
    const { workflow, mayBeSkipped } = state;
    const { workflow_runs: runs } = await call('GET',
      `/actions/workflows/${workflow}/runs?head_sha=${commit}&event=push&branch=${recipe.branch}&per_page=100`);
    const found = runs.filter(r => r.head_sha === commit && r.event === 'push' && r.head_branch === recipe.branch)
      .sort((a, b) => b.run_number - a.run_number)[0];
    // Right after a restart GitHub may still show the attempt before it.
    if (found?.status !== 'completed' || found.run_attempt <= state.attempt) {
      log(`Waiting for ${workflow} on ${commit}: ${found?.status === 'completed' ? 'starting again' : found?.status || 'not started'}`);
      return;
    }
    const jobs = [];
    let total;
    for (let page = 1; ; page++) {
      const list = await call('GET', `/actions/runs/${found.id}/jobs?filter=latest&per_page=100&page=${page}`);
      total = list.total_count;
      jobs.push(...list.jobs);
      if (!list.jobs.length || jobs.length >= total) break;
    }
    // A job that is missing from the answer may be one that failed.
    if (jobs.length !== total) {
      log(`Waiting for ${workflow} on ${commit}: GitHub listed ${jobs.length} of ${total} jobs`);
      return;
    }
    const passed = jobs.filter(job => job.conclusion === 'success');
    const skipped = jobs.filter(job => job.conclusion === 'skipped' && mayBeSkipped.includes(job.name));
    if (found.conclusion === 'success' && passed.length && passed.length + skipped.length === jobs.length) {
      log(`Checks passed for ${commit}: ${workflow} run ${found.id}, ${passed.length} jobs`);
      state.seen = { workflow, name: found.name, id: found.id, attempt: found.run_attempt, url: found.html_url, created_at: found.created_at,
        updated_at: found.updated_at, jobs: passed.map(job => job.name).sort(), skipped: skipped.map(job => job.name).sort() };
      return;
    }
    const ended = `${workflow} run ${found.id} for ${commit} ended as ${found.conclusion}. `;
    const others = jobs.filter(job => !passed.includes(job) && !skipped.includes(job));
    let idle = restarts > 0 && found.conclusion === 'failure' && others.length > 0;
    for (const job of others) idle = idle && await neverStarted(call, job);
    if (!idle) throw new Error(ended + 'Find out why. Re-run it only if this version is not the cause, and then re-run this workflow.');
    const names = others.map(job => job.name).sort().join(', ');
    if (state.restarted === restarts) {
      throw new Error(`${ended}GitHub had no machine for ${names}, also after ${restarts} restarts. Nothing was released. Re-run this workflow later.`);
    }
    state.restarted++;
    try {
      await call('POST', `/actions/runs/${found.id}/rerun-failed-jobs`);
      state.attempt = found.run_attempt;
    } catch (error) {
      if (error.final) throw error;
      // The answer is lost, but the restart may have been made. The next look shows which.
      log(error.message);
    }
    log(`Restart ${state.restarted} of at most ${restarts} for ${workflow} run ${found.id}: GitHub had no machine for ${names}`);
  }

  for (; ; await sleep(pause)) {
    for (const state of states) if (!state.seen) await look(state);
    const open = states.filter(state => !state.seen).map(state => state.workflow);
    if (!open.length) return states.map(state => state.seen);
    if (Date.now() >= end) throw new Error(`${open.join(' and ')} has not finished for ${commit}. Nothing was released. Re-run this workflow later.`);
  }
}

// Re-runs keep their old commit. Once the version file changed on the default branch after it (a revert, a later
// version), releasing the old commit would publish code that the branch has moved on from.
async function requireCurrent(call, recipe, release, commit) {
  const { versionFile: file, branch } = recipe;
  const { content } = await call('GET', `/contents/${file}?ref=${branch}`);
  const version = recipe.readVersion(Buffer.from(content, 'base64').toString('utf8'));
  const [newest] = await call('GET', `/commits?sha=${branch}&path=${file}&per_page=1`);
  const { status } = await call('GET', `/compare/${newest.sha}...${commit}`);
  if (version !== release.version || (status !== 'ahead' && status !== 'identical')) {
    throw new Error(`${file} on ${branch} (${version}) has moved on from ${commit}, so ${release.tag} is not released from it`);
  }
}

// GitHub does not use target_commitish once the tag exists, so with a kept tag only the tag itself, which inspect() has
// checked, says which commit is released.
async function compareDraft(call, id, release, commit, assets, tagged) {
  const draft = await call('GET', `/releases/${id}`);
  const wrong = Object.entries({ draft: true, prerelease: false, tag_name: release.tag, name: release.title,
    body: release.body, ...(tagged ? {} : { target_commitish: commit }) }).filter(([key, value]) => draft[key] !== value).map(([key]) => key);
  if (draft.assets.map(a => a.name).sort().join() !== assets.map(a => a.name).sort().join()) wrong.push('asset names');
  for (const { name, bytes } of assets) {
    const found = draft.assets.find(a => a.name === name);
    if (found && sha256(await call('GET', `/releases/assets/${found.id}`, { raw: true })) !== sha256(bytes)) wrong.push(name);
  }
  if (wrong.length) throw new Error('The draft differs from what was sent: ' + wrong.join(', '));
}

async function publish(call, recipe, release, commit, assets, { log = console.log, ...checks } = {}) {
  const first = await inspect(call, release, commit);
  if (first.state === 'published') return log(`${release.tag} is already published. Nothing changed.`);
  await requireChecks(call, recipe, commit, { log, ...checks });
  await requireCurrent(call, recipe, release, commit);

  // Start clean: remove the drafts an earlier run of this workflow left, and stop at anything a person made.
  // Drafts are visible only to people with write access.
  const left = [];
  for (let page = 1; ; page++) {
    const list = await call('GET', `/releases?per_page=100&page=${page}`);
    left.push(...list.filter(r => r.draft && r.tag_name === release.tag));
    if (list.length < 100) break;
  }
  if (left.some(r => r.author?.login !== BOT.name)) throw new Error(`Someone else's draft uses ${release.tag}. Publish or delete it first.`);
  for (const { id } of left) {
    const now = await call('GET', `/releases/${id}`, { allow404: true });
    if (now && !now.draft) throw new Error(`${release.tag} was published by hand during this run`);
    await call('DELETE', `/releases/${id}`, { allow404: true });
  }

  const draft = await call('POST', '/releases', { json: { tag_name: release.tag, target_commitish: commit,
    name: release.title, body: release.body, draft: true, prerelease: false } });
  const upload = draft.upload_url.replace(/\{.*$/, '');
  for (const { name, bytes } of assets) {
    await call('POST', `${upload}?name=${encodeURIComponent(name)}`,
      { bytes, type: TYPES[path.extname(name)] || 'application/octet-stream' });
  }
  await compareDraft(call, draft.id, release, commit, assets, first.state === 'leftover');
  log(`Draft ${draft.id} matches the notes and all ${assets.length} files`);

  // Looked up again here, because the steps above can take a while.
  await requireCurrent(call, recipe, release, commit);
  const before = await inspect(call, release, commit);
  if (before.state === 'published') throw new Error(`${release.tag} was published by hand during this run`);
  // A tag that an earlier run left on this commit is the right one. Rules of the repository may forbid deleting it.
  // A new tag object is not visible until a ref points at it.
  const { sha } = before.state === 'leftover' ? { sha: before.id } : await call('POST', '/git/tags', { json: { tag: release.tag,
    message: `${release.title}\n`, object: commit, type: 'commit', tagger: { ...BOT, date: new Date().toISOString() } } });
  let placed = before.state === 'leftover';
  try {
    if (!placed) await call('POST', '/git/refs', { json: { ref: `refs/tags/${release.tag}`, sha } });
    placed = true;
    await call('PATCH', `/releases/${draft.id}`, { json: { draft: false, make_latest: 'legacy' } });
  } catch (error) {
    if (!await undo(call, release, draft.id, sha, placed, log, recipe.keepsTags)) throw error;
  }
  const live = await call('GET', `/releases/${draft.id}`);
  const tag = await readTag(call, release.tag);
  if (live.draft || tag?.id !== sha) throw new Error(`Look at ${release.tag} by hand: the release or its tag is not what was published`);
  log(`Published ${live.html_url} (immutable: ${live.immutable ?? 'not stated'})`);
  return true;
}

// Removes the tag this run placed. Returns true if the release is public after all: the answer may be lost
// after the change was made. Never throws, so that the first error is the one reported.
// With recipe.keepsTags a rule of the repository protects the tag: it stays, and a re-run finishes with it.
async function undo(call, release, id, sha, placed, log, keepsTags) {
  try {
    if (!(await call('GET', `/releases/${id}`)).draft) return true;
    const taken = await call('GET', `/releases/tags/${release.tag}`, { allow404: true });
    const tag = await readTag(call, release.tag);
    if (keepsTags) {
      if (tag) log(`Tag ${release.tag} stays without a release, as the tag rule of this repository demands. Re-run this workflow to finish.`);
      return false;
    }
    if (!taken && (tag ? tag.id === sha : placed)) {
      await call('DELETE', `/git/refs/tags/${release.tag}`, { allow404: true });
      // A lost request may still have gone through in the meantime.
      if (!(await call('GET', `/releases/${id}`)).draft) return true;
      log(`Removed tag ${release.tag} because publishing failed`);
    }
  } catch (error) {
    log(`Tag ${release.tag} may remain without a release (${error.message}). Re-run this workflow to finish.`);
  }
  return false;
}

// Builds the last published version again with the current recipe and the current recipe.tools, the build scripts
// of the repository, and sets it beside the published files.
async function compareBaseline(call, recipe, repo = ROOT) {
  const { tag } = recipe.baseline;
  const version = requireVersion(tag.slice(1));
  const live = await call('GET', `/releases/tags/${tag}`);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'release-baseline-'));
  const tree = path.join(dir, 'tree');
  const out = path.join(dir, 'out');
  git(['worktree', 'add', '--detach', tree, `refs/tags/${tag}`], repo);
  try {
    for (const name of recipe.tools || []) fs.copyFileSync(path.join(repo, name), path.join(tree, name));
    const rows = [];
    const add = (name, built, published, explained) => rows.push({ name, built: built && sha256(built), published: published && sha256(published),
      same: Boolean(built && published && built.equals(published)), explained });
    const notes = path.join(tree, `docs/releases/${tag}.md`);
    if (fs.existsSync(notes)) add('release text', Buffer.from(describe(recipe, version, fs.readFileSync(notes, 'utf8')).body), Buffer.from(live.body));
    build(recipe, tree, version, out);
    const made = readAssets(recipe, out, version);
    for (const name of new Set([...made.map(a => a.name), ...live.assets.map(a => a.name)])) {
      const found = live.assets.find(a => a.name === name);
      const published = found && await call('GET', `/releases/assets/${found.id}`, { raw: true });
      const built = made.find(a => a.name === name)?.bytes;
      const explain = recipe.baseline.differs?.[name];
      // A stated difference still has to hold: explain() throws or returns the reason.
      add(name, built, published, explain && !(built && published && built.equals(published)) ? explain(built, published) : undefined);
    }
    return { rows, ok: rows.every(r => r.same || r.explained) };
  } finally {
    git(['worktree', 'remove', '--force', tree], repo);
  }
}

// What merging the pull request would do, as far as it can be known now.
async function forecast(call, recipe, version, base) {
  const tag = `v${version}`;
  if (await call('GET', `/releases/tags/${tag}`, { allow404: true })) {
    return `${tag} is already published, so merging this releases nothing. This changes if ${recipe.branch} gets an unpublished version first.`;
  }
  if (base !== recipe.branch) return `${tag} is not published. It will be once this reaches ${recipe.branch}.`;
  const blocked = await readTag(call, tag) ? ` Tag ${tag} already exists and has to be sorted out first.` : '';
  return `**Merging this publishes ${tag} to everyone.**${blocked}`;
}

async function main([command, value], env = process.env, { fetch = globalThis.fetch, recipe = require('./recipe.cjs'), root = ROOT, ...checks } = {}) {
  const commit = env.GITHUB_SHA;
  const call = github({ token: env.GITHUB_TOKEN, repo: env.GITHUB_REPOSITORY, fetch });
  const report = text => { console.log(text); if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, text + '\n'); };
  const requireCheckout = () => { if (git(['rev-parse', 'HEAD'], root) !== commit) throw new Error('The checkout is not GITHUB_SHA'); };
  if (command === 'check') {
    requireCheckout();
    const tag = `v${currentVersion(recipe, root)}`;
    const published = await call('GET', `/releases/tags/${tag}`, { allow404: true });
    if (!published) {
      const release = readRelease(recipe, root);
      requireGate(recipe, root, release.version);
      await inspect(call, release, commit);
      // Only this command restarts checks. The job that publishes has no permission for it.
      await requireChecks(call, recipe, commit, { restarts: recipe.restarts, ...checks });
      await requireCurrent(call, recipe, release, commit);
    }
    report(published ? `${tag} is already published. Nothing to do.` : `${tag}: publishing from ${commit}`);
    if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `publish=${!published}\n`);
  } else if (command === 'build') {
    requireCheckout();
    const { version } = readRelease(recipe, root);
    requireGate(recipe, root, version);
    // Only a recipe that records the checks gets to see them.
    const facts = recipe.recordsChecks ? { commit, checks: await requireChecks(call, recipe, commit, checks) } : undefined;
    build(recipe, root, version, path.resolve(value), facts);
    console.log(listing(readAssets(recipe, value, version)));
  } else if (command === 'publish') {
    requireCheckout();
    const release = readRelease(recipe, root);
    requireGate(recipe, root, release.version);
    const assets = readAssets(recipe, value, release.version);
    const published = await publish(call, recipe, release, commit, assets, { log: report, ...checks });
    // For the job that signs them. A re-run that finds the release public has built other files than the public ones.
    if (published && env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `sums<<END_OF_SUMS\n${listing(assets)}\nEND_OF_SUMS\n`);
  } else if (command === 'trial') {
    const version = currentVersion(recipe, root);
    requireSameVersion(recipe, root, version);
    const outcome = await forecast(call, recipe, version, env.GITHUB_BASE_REF);
    report(outcome);
    // A version that is already out may be older than its notes file.
    if (!outcome.includes('already published')) {
      const { title, body } = readRelease(recipe, root);
      report(`\nTitle: ${title}\n\nThe release text has ${body.length} characters.`);
    }
    // The files of a version that is out come from its tag and not from this change.
    if (!outcome.includes('already published')) {
      const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'release-trial-')), 'out');
      build(recipe, root, version, out);
      report('\nTrial build of this change:\n\n```\n' + listing(readAssets(recipe, out, version)) + '\n```\n');
    }
    const { rows, ok } = await compareBaseline(call, recipe, root);
    report(`Rebuilt from tag ${recipe.baseline.tag} and compared with the published release:\n\n| File | Built here | Published | Same |\n|---|---|---|---|`);
    report(rows.map(r => `| ${r.name} | \`${r.built || 'none'}\` | \`${r.published || 'none'}\` | ${r.same ? 'yes' : r.explained ? `no: ${r.explained}` : '**no**'} |`).join('\n'));
    if (!ok) throw new Error(`The build no longer reproduces ${recipe.baseline.tag}`);
    // Last, so that a pull request still waiting for its review shows everything else first.
    if (!outcome.includes('already published')) requireGate(recipe, root, version);
  } else {
    throw new Error('Usage: release.cjs check | build <dir> | publish <dir> | trial');
  }
}

// Text from a file or an answer cannot start a workflow command of its own.
const escape = text => text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');

if (require.main === module) {
  main(process.argv.slice(2)).catch(error => {
    console.error('::error::' + escape(error.message));
    process.exitCode = 1;
  });
}

module.exports = { describe, currentVersion, requireSameVersion, readRelease, build, github, inspect, neverStarted, requireChecks, requireCurrent, publish,
  compareBaseline, forecast, main, run, escape, sha256, BOT, ROOT };
