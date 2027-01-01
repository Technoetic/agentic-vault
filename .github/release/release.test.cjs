'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const os = require('node:os');
const { describe, currentVersion, requireSameVersion, readRelease, build, github, inspect, requireChecks, publish, compareBaseline, forecast, main, run,
  escape, sha256, BOT, ROOT } = require('./release.cjs');
const real = require('./recipe.cjs');

const COMMIT = 'c'.repeat(40);
const OTHER = 'd'.repeat(40);
const recipe = { branch: 'trunk', versionFile: 'package.json', readVersion: text => JSON.parse(text).version, versions: () => ({}), wait: 0, titleInBody: true,
  checks: [{ workflow: 'verify.yml', mayBeSkipped: ['By hand'] }], assets: v => [`thing-${v}.zip`, 'SHA256SUMS'] };
const release = describe(recipe, '9.8.7', '# Thing `v9.8.7`: new\n\nNotes\n');
const files = recipe.assets(release.version).map(name => ({ name, bytes: Buffer.from('content of ' + name) }));
const quiet = { log() {}, wait: 0, pause: 0 };

// An in-memory GitHub with the calls release.cjs makes. fault(method, url) returns 'before' (nothing happens),
// 'after' (the change is made, the answer is lost) or nothing. compare is how COMMIT stands to the last change
// of the version file on the branch, and onMain is the version there. keepTags is a rule against deleting tags.
function fake({ fault = () => {}, conclusion = 'success', jobs = ['success', 'success'], status = 'completed', later = [], said = {}, compare = 'ahead', onMain = release.version, keepTags = false } = {}) {
  const hub = { fault, releases: [], refs: {}, tags: {}, files: {}, writes: [], next: 1,
    runs: [{ id: 5, run_number: 5, head_sha: COMMIT, event: 'push', head_branch: 'trunk', run_attempt: 1, status, conclusion }] };
  // later[n] is what restart n + 1 does to the run and its jobs. Without an entry the run ends as it did before.
  hub.jobs = jobs;
  const reply = (code, body) => ({ code, body });
  const byId = id => hub.releases.find(r => r.id === Number(id));
  const routes = [
    ['GET', /^\/releases\/tags\/(.+)$/, ([tag]) => { const r = hub.releases.find(x => !x.draft && x.tag_name === tag); return reply(r ? 200 : 404, r); }],
    ['GET', /^\/releases\?per_page=100&page=(\d+)$/, ([page]) => reply(200, hub.releases.slice(100 * page - 100, 100 * page))],
    ['GET', /^\/releases\/assets\/(\d+)$/, ([id]) => reply(200, hub.files[id])],
    ['GET', /^\/releases\/(\d+)$/, ([id]) => reply(byId(id) ? 200 : 404, byId(id))],
    ['POST', /^\/releases$/, (_, body) => {
      const r = { ...body, id: hub.next++, author: { login: BOT.name }, assets: [], html_url: 'https://example.invalid' };
      r.upload_url = `https://uploads.github.com/releases/${r.id}/assets{?name,label}`;
      hub.releases.push(r);
      return reply(201, r);
    }],
    ['POST', /^https:\/\/uploads\.github\.com\/releases\/(\d+)\/assets\?name=(.+)$/, ([id, name], body) => {
      const asset = { id: hub.next++, name: decodeURIComponent(name) };
      hub.files[asset.id] = body;
      byId(id).assets.push(asset);
      return reply(201, asset);
    }],
    ['PATCH', /^\/releases\/(\d+)$/, ([id], body) => {
      const r = Object.assign(byId(id), body);
      if (!r.draft) assert.ok(hub.refs[r.tag_name], 'published before the tag existed');
      return reply(200, r);
    }],
    ['DELETE', /^\/releases\/(\d+)$/, ([id]) => {
      assert.ok(byId(id).draft, 'deleted a published release');
      hub.releases = hub.releases.filter(r => r !== byId(id));
      return reply(204);
    }],
    ['GET', /^\/contents\/package\.json\?ref=trunk$/, () => reply(200, { content: Buffer.from(JSON.stringify({ version: onMain })).toString('base64') })],
    ['GET', /^\/commits\?sha=trunk&path=package\.json&per_page=1$/, () => reply(200, [{ sha: 'e'.repeat(40) }])],
    ['GET', /^\/compare\/e{40}\.\.\.[0-9a-f]{40}$/, () => reply(200, { status: compare })],
    ['GET', /^\/git\/ref\/tags\/(.+)$/, ([tag]) => reply(hub.refs[tag] ? 200 : 404, { object: hub.refs[tag] })],
    ['GET', /^\/git\/tags\/(.+)$/, ([sha]) => reply(200, hub.tags[sha])],
    ['POST', /^\/git\/tags$/, (_, { message, tagger, object }) => {
      const sha = 'tag' + hub.next++;
      hub.tags[sha] = { sha, message, tagger, object: { sha: object } };
      return reply(201, hub.tags[sha]);
    }],
    ['POST', /^\/git\/refs$/, (_, { ref, sha }) => { hub.refs[ref.replace('refs/tags/', '')] = { type: 'tag', sha }; return reply(201, {}); }],
    ['DELETE', /^\/git\/refs\/tags\/(.+)$/, ([tag]) => { if (keepTags) return reply(422, { message: 'Repository rule violations found' }); delete hub.refs[tag]; return reply(204); }],
    ['GET', /^\/actions\/workflows\/verify\.yml\/runs\?/, () => reply(200, { workflow_runs: hub.runs })],
    ['POST', /^\/actions\/runs\/5\/rerun-failed-jobs$/, () => {
      const { jobs: next, ...change } = later.shift() || {};
      hub.jobs = next || hub.jobs;
      Object.assign(hub.runs[0], change, { run_attempt: hub.runs[0].run_attempt + 1 });
      return reply(201, {});
    }],
    ['GET', /^\/check-runs\/(\d+)\/annotations\?/, ([id]) => reply(200, (said[id] || []).map(message => ({ message })))],
    ['GET', /^\/actions\/runs\/5\/jobs\?/, (_, __, url) => reply(200, { total_count: hub.jobs.length, jobs: hub.jobs.slice(100 * url.match(/&page=(\d+)$/)[1] - 100).slice(0, 100)
      .map(j => ({ name: 'Test', ...(typeof j === 'string' ? { conclusion: j } : j) })) })],
  ];
  const fetch = async (address, { method, body }) => {
    const url = address.replace(/^https:\/\/api\.github\.com\/repos\/[^/]+\/[^/]+/, '');
    const failure = hub.fault(method, url);
    if (failure === 'before') return new Response('unavailable', { status: 503 });
    const [, pattern, handle] = routes.find(([m, p]) => m === method && p.test(url)) || assert.fail(`${method} ${url}`);
    const json = typeof body === 'string' ? JSON.parse(body) : body;
    const { code, body: answer } = handle(url.match(pattern).slice(1), json, url);
    if (method !== 'GET') hub.writes.push(`${method} ${url}`);
    if (failure === 'after') throw new Error('connection lost');
    return new Response(code === 204 ? null : Buffer.isBuffer(answer) ? answer : JSON.stringify(answer ?? {}), { status: code });
  };
  hub.fetch = fetch;
  hub.call = github({ token: 't', repo: 'o/r', fetch, pause: 0 });
  hub.publish = (commit = COMMIT) => publish(hub.call, recipe, release, commit, files, quiet);
  return hub;
}

function assertPublished(hub) {
  assert.equal(hub.releases.length, 1);
  const [live] = hub.releases;
  assert.deepEqual([live.draft, live.tag_name, live.name, live.body], [false, release.tag, release.title, release.body]);
  assert.deepEqual(live.assets.map(a => [a.name, String(hub.files[a.id])]), files.map(f => [f.name, String(f.bytes)]));
  const tag = hub.tags[hub.refs[release.tag].sha];
  assert.deepEqual([tag.object.sha, tag.message, tag.tagger.name], [COMMIT, release.title + '\n', BOT.name]);
}

const scratch = () => fs.mkdtempSync(path.join(os.tmpdir(), 'release-test-'));

test('the notes give the title and the text', () => {
  assert.deepEqual([release.tag, release.title, release.body], ['v9.8.7', 'Thing v9.8.7: new', '# Thing `v9.8.7`: new\n\nNotes\n']);
  const apart = describe({ ...recipe, titleInBody: false }, '9.8.7', '\uFEFF# Thing 9.8.7\r\n\r\n## New\r\n\r\nNotes');
  assert.deepEqual([apart.title, apart.body], ['Thing 9.8.7', '## New\n\nNotes\n']);
  for (const notes of ['# Thing 1.9.8.7\n\nNotes', '# Thing 9.8.7-beta\n\nNotes', `# Thing 9.8.7\n\n${'x'.repeat(125001)}`, '', 'Thing 9.8.7\n\nNotes', '## Thing 9.8.7\n\nNotes', '# Thing\n\nNotes', '# Thing 9.8.6\n\nNotes', '# Thing 19.8.7\n\nNotes',
    '# Thing 9.8.7-rc.1\n\nNotes', '# Thing 9.8.71\n\nNotes', '# Thing 9.8.7\n\n']) {
    assert.throws(() => describe(recipe, '9.8.7', notes), /docs\/releases\/v9\.8\.7\.md/, notes);
  }
  for (const bad of ['1.2', '1.2.3-rc.1', '1.2.3\n', '01.2.3', '$(id)', undefined]) assert.throws(() => describe(recipe, bad, ''), /Unsupported/);
});

test('a release needs notes and one version everywhere', () => {
  const root = scratch();
  const at = (name, text) => { fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true }); fs.writeFileSync(path.join(root, name), text); };
  const strict = { ...recipe, versions: (read, all) => ({ 'other.txt': all('other.txt', /v([\d.]+)/g) }) };
  at('package.json', '{"version":"9.8.7"}');
  at('other.txt', 'v9.8.7 v9.8.7');
  assert.throws(() => readRelease(strict, root), /Missing release notes/);
  at('docs/releases/v9.8.7.md', '# Thing 9.8.7\n\nNotes\n');
  assert.equal(readRelease(strict, root).title, 'Thing 9.8.7');
  at('other.txt', 'v9.8.7 v9.8.6');
  assert.throws(() => readRelease(strict, root), /package\.json has 9\.8\.7, but other\.txt has 9\.8\.7 and 9\.8\.6/);
  at('other.txt', '');
  assert.throws(() => readRelease(strict, root), /other\.txt has none/);
});

test('a build has to make exactly the listed files, away from the tokens and the local time zone', () => {
  const make = names => ({ ...recipe, build: ({ out }) => names.forEach(name => fs.writeFileSync(path.join(out, name), 'x')) });
  build(make(recipe.assets('9.8.7')), '.', '9.8.7', path.join(scratch(), 'out'));
  for (const names of [[], ['SHA256SUMS'], [...recipe.assets('9.8.7'), 'extra']]) {
    assert.throws(() => build(make(names), '.', '9.8.7', path.join(scratch(), 'out')), /Unexpected release files/);
  }
  const before = { ...process.env };
  Object.assign(process.env, { GITHUB_TOKEN: 'secret', GH_TOKEN: 'secret', TZ: 'Asia/Seoul' });
  try {
    const seen = String(run('.', process.execPath, ['-p', '[process.env.GITHUB_TOKEN, process.env.GH_TOKEN, process.env.TZ].join()']));
    assert.equal(seen.trim(), ',,UTC0');
  } finally {
    for (const key of ['GITHUB_TOKEN', 'GH_TOKEN', 'TZ']) before[key] === undefined ? delete process.env[key] : process.env[key] = before[key];
  }
});

test('a new version is drafted, compared, tagged and published in that order', async () => {
  const hub = fake();
  await hub.publish();
  assertPublished(hub);
  assert.deepEqual(hub.writes.map(w => w.replace(/\?.*/, '')), ['POST /releases',
    ...files.map(() => 'POST https://uploads.github.com/releases/1/assets'), 'POST /git/tags', 'POST /git/refs', 'PATCH /releases/1']);
  const before = hub.writes.length;
  await hub.publish();
  await hub.publish(OTHER);
  assert.equal(hub.writes.length, before, 'a published version must not change');
});

for (const keepTags of [false, true]) test(`the run after a failed write finishes${keepTags ? ', also where tags cannot be deleted' : ', and no tag is left without a release'}`, async () => {
  const clean = fake();
  await clean.publish();
  for (const [index, target] of clean.writes.entries()) {
    const matches = (method, url) => `${method} ${url}` === target;
    for (const kind of ['before', 'after']) {
      // The step keeps failing during the first run, and GitHub can still be read.
      const hub = fake({ keepTags, fault: (m, u) => matches(m, u) ? kind : undefined });
      await hub.publish().catch(() => {});
      const live = hub.releases.some(r => !r.draft);
      if (!keepTags) assert.equal(Boolean(hub.refs[release.tag]), live, `${kind} ${target}`);
      hub.fault = () => {};
      await hub.publish();
      assertPublished(hub);

      // The runner dies at the step, so nothing can be cleaned up.
      let dead = false;
      const killed = fake({ keepTags, fault: (m, u) => { if (dead) return 'before'; if (matches(m, u)) { dead = true; return kind; } } });
      await assert.rejects(killed.publish(), undefined, `${kind} ${target} (${index})`);
      killed.fault = () => {};
      await killed.publish();
      assertPublished(killed);
    }
  }
});

test('a run that cannot read GitHub after tagging reports the first error, and the next run finishes', async () => {
  for (const read of [/^\/releases\/\d+$/, /^\/releases\/tags/, /^\/git\/ref/, /^\/git\/tags/]) {
    let tagged = false;
    const hub = fake({ fault: (m, u) => {
      if (m === 'PATCH') { tagged = true; return 'before'; }
      return tagged && m === 'GET' && read.test(u) ? 'before' : undefined;
    } });
    await assert.rejects(hub.publish(), /^Error: PATCH/);
    hub.fault = () => {};
    await hub.publish();
    assertPublished(hub);
  }
});

test('a run that fails again while publishing also removes the tag an earlier run left', async () => {
  for (const [method, pattern, kept] of [['POST', /^\/releases$/, true], ['PATCH', /./, false]]) {
    let dead = false;
    const hub = fake({ fault: m => { if (dead) return 'before'; if (m === 'PATCH') { dead = true; return 'before'; } } });
    await assert.rejects(hub.publish());
    assert.ok(hub.refs[release.tag]);
    hub.fault = (m, u) => m === method && pattern.test(u) ? 'before' : undefined;
    await assert.rejects(hub.publish());
    assert.equal(Boolean(hub.refs[release.tag]), kept);
  }
});

test('with keepsTags the tag of a failed run stays without a try to delete it, and the next run finishes with it', async () => {
  const lines = [];
  const hub = fake({ keepTags: true, fault: m => (m === 'PATCH' ? 'before' : undefined) });
  const go = () => publish(hub.call, { ...recipe, keepsTags: true }, release, COMMIT, files, { ...quiet, log: line => lines.push(line) });
  await assert.rejects(go(), /^Error: PATCH/);
  const kept = hub.refs[release.tag].sha;
  assert.ok(lines.some(line => /stays without a release/.test(line)));
  hub.fault = () => {};
  await go();
  assertPublished(hub);
  assert.equal(hub.refs[release.tag].sha, kept, 'the tag object may not change');
  assert.equal(Object.keys(hub.tags).length, 1);
  assert.ok(!hub.writes.some(write => write.startsWith('DELETE /git/refs')));
  // A tag that was never placed is not reported as staying.
  const none = [];
  const early = fake({ fault: (m, u) => (u === '/git/refs' ? 'before' : undefined) });
  await assert.rejects(publish(early.call, { ...recipe, keepsTags: true }, release, COMMIT, files, { ...quiet, log: line => none.push(line) }));
  assert.ok(!none.some(line => /stays/.test(line)));
});

test('undoing never removes a tag or release that a person made during the run', async () => {
  const tagged = fake();
  tagged.fault = (m, u) => {
    if (m !== 'POST' || u !== '/git/refs') return undefined;
    tagged.refs[release.tag] = { type: 'commit', sha: COMMIT };
    return 'before';
  };
  await assert.rejects(tagged.publish());
  assert.deepEqual(tagged.refs[release.tag], { type: 'commit', sha: COMMIT });

  const published = fake();
  published.fault = m => {
    if (m !== 'PATCH') return undefined;
    if (published.releases.length === 1) published.releases.push({ id: 99, draft: false, tag_name: release.tag, assets: [] });
    return 'before';
  };
  await assert.rejects(published.publish());
  assert.ok(published.refs[release.tag]);
  assert.ok(published.releases.some(r => r.id === 99));
});

test('a commit whose version file was changed on the branch since is not released', async () => {
  for (const options of [{ compare: 'behind' }, { compare: 'diverged' }, { onMain: '9.8.6' }]) {
    const hub = fake(options);
    await assert.rejects(hub.publish(), /package\.json on trunk .* has moved on/);
    assert.deepEqual(hub.writes, []);
  }
  // The branch moves on while the draft is being filled.
  const late = fake();
  let compared = 0;
  late.fault = (m, u) => { if (u.startsWith('/compare/') && compared++) return 'before'; };
  await assert.rejects(late.publish(), /compare/);
  assert.deepEqual([compared > 1, late.refs, late.releases.every(x => x.draft)], [true, {}, true]);
  const same = fake({ compare: 'identical' });
  await same.publish();
  assertPublished(same);
});

test('a leftover draft or tag that a person publishes or replaces during the run is kept', async () => {
  const leftover = async () => {
    let dead = false;
    const hub = fake({ fault: m => { if (dead) return 'before'; if (m === 'PATCH') { dead = true; return 'before'; } } });
    await assert.rejects(hub.publish());
    hub.writes.length = 0;
    return hub;
  };
  // When the run has listed the drafts and looks at one again.
  const shown = await leftover();
  shown.fault = (m, u) => { if (m === 'GET' && /^\/releases\/\d+$/.test(u)) shown.releases[0].draft = false; };
  await assert.rejects(shown.publish(), /published by hand/);
  assert.deepEqual(shown.writes, []);
  // When the run has read the checks. Its own draft stays a draft, and the next run has nothing to do.
  const early = await leftover();
  early.fault = (m, u) => { if (m === 'GET' && /^\/actions\/runs\/5\/jobs/.test(u)) early.releases[0].draft = false; };
  await assert.rejects(early.publish(), /published by hand/);
  assert.deepEqual([early.releases.map(x => x.draft), Boolean(early.refs[release.tag])], [[false, true], true]);
  const replaced = await leftover();
  replaced.fault = (m, u) => { if (/jobs/.test(u)) replaced.refs[release.tag] = { type: 'commit', sha: COMMIT }; };
  await assert.rejects(replaced.publish(), /without a published release/);
  assert.deepEqual(replaced.refs[release.tag], { type: 'commit', sha: COMMIT });
});

test('long lists are read to the end', async () => {
  const hub = fake();
  for (let id = 1000; id < 1100; id++) hub.releases.push({ id, draft: false, tag_name: `v0.0.${id}`, assets: [] });
  hub.releases.push({ id: 99, draft: true, tag_name: release.tag, author: { login: BOT.name }, assets: [] });
  await hub.publish();
  assert.ok(!hub.releases.some(r => r.id === 99), 'a leftover draft on the second page stayed');
  const many = fake({ jobs: [...Array(100).fill('success'), 'failure'] });
  await assert.rejects(many.publish(), /verify\.yml/);
});

test('a read that fails for a moment is repeated', async () => {
  let failed = 0;
  const hub = fake({ fault: m => m !== 'POST' && failed++ % 3 === 0 ? 'before' : undefined });
  await hub.publish();
  assertPublished(hub);
});

test('drafts of other versions stay, and a POST is sent once', async () => {
  const hub = fake();
  hub.releases.push({ id: 99, draft: true, tag_name: 'v9.8.6', author: { login: BOT.name }, assets: [] });
  await hub.publish();
  assert.deepEqual(hub.releases.map(r => [r.tag_name, r.draft]), [['v9.8.6', true], [release.tag, false]]);
  let posts = 0;
  const failing = fake({ fault: m => { if (m === 'POST') { posts++; return 'before'; } } });
  await assert.rejects(failing.publish());
  assert.equal(posts, 1);
});

test('a pull request says what merging it does', async () => {
  const hub = fake();
  assert.match(await forecast(hub.call, recipe, release.version, 'trunk'), /^\*\*Merging this publishes v9\.8\.7 to everyone\.\*\*$/);
  assert.match(await forecast(hub.call, recipe, release.version, 'topic'), /once this reaches trunk/);
  await hub.publish();
  assert.match(await forecast(hub.call, recipe, release.version, 'trunk'), /releases nothing/);
});

// A repository of its own with one unpublished version, and a recipe that packs its package.json.
function project() {
  const root = scratch();
  const g = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...args], { cwd: root, encoding: 'utf8' }).trim();
  g('init', '-q');
  fs.writeFileSync(path.join(root, 'package.json'), '{"version":"9.8.7"}');
  fs.mkdirSync(path.join(root, 'docs/releases'), { recursive: true });
  fs.writeFileSync(path.join(root, 'docs/releases/v9.8.7.md'), '# Thing 9.8.7\n\nNotes\n');
  g('add', '.');
  g('commit', '-qm', 'x');
  const mine = { ...recipe, assets: () => ['thing.zip'],
    build: ({ root: from, out }) => fs.copyFileSync(path.join(from, 'package.json'), path.join(out, 'thing.zip')) };
  return { root, g, mine, head: g('rev-parse', 'HEAD') };
}

test('the commands publish an unpublished version from the checked out commit, once', async () => {
  const { root, head, mine } = project();
  const output = path.join(scratch(), 'output');
  const out = path.join(scratch(), 'out');
  const command = async (hub, args, sha = head) => {
    fs.writeFileSync(output, '');
    await main(args, { GITHUB_SHA: sha, GITHUB_REPOSITORY: 'o/r', GITHUB_OUTPUT: output }, { fetch: hub.fetch, recipe: mine, root, wait: 0, pause: 0 });
    return fs.readFileSync(output, 'utf8');
  };
  const at = options => { const hub = fake(options); hub.runs[0].head_sha = head; return hub; };
  const hub = at();
  assert.equal(await command(hub, ['check']), 'publish=true\n');
  assert.deepEqual(hub.writes, []);
  await command(hub, ['build', out]);
  const sums = `sums<<END_OF_SUMS\n${sha256(fs.readFileSync(path.join(out, 'thing.zip')))}  thing.zip\nEND_OF_SUMS\n`;
  assert.equal(await command(hub, ['publish', out]), sums);
  assert.deepEqual([hub.releases[0].draft, hub.releases[0].name, hub.releases[0].target_commitish, hub.releases[0].make_latest], [false, 'Thing 9.8.7', head, 'legacy']);
  assert.equal(await command(hub, ['check']), 'publish=false\n');
  // What a second run builds is not what is public, so it passes no digests on.
  assert.equal(await command(hub, ['publish', out]), '');
  for (const args of [['check'], ['build', path.join(scratch(), 'out')], ['publish', out]]) await assert.rejects(command(at(), args, OTHER), /not GITHUB_SHA/);
  for (const options of [{ conclusion: 'failure' }, { compare: 'behind' }]) await assert.rejects(command(at(options), ['check']));
});

test('nothing is read, built or written for a version that its gate stops, and a published version needs no gate', async () => {
  const { root, head, mine } = project();
  const out = path.join(scratch(), 'out');
  const asked = [];
  const stopped = { ...mine, gate: ({ version, root: where }) => { asked.push([version, where]); throw new Error('no review on record'); } };
  const command = (hub, args, use = stopped) => main(args, { GITHUB_SHA: head, GITHUB_REPOSITORY: 'o/r' }, { fetch: hub.fetch, recipe: use, root, wait: 0, pause: 0 });
  const at = () => { const hub = fake(); hub.runs[0].head_sha = head; return hub; };
  await command(at(), ['build', out], mine);
  const again = path.join(scratch(), 'out');
  for (const args of [['check'], ['build', again], ['publish', out]]) {
    const hub = at();
    await assert.rejects(command(hub, args), /no review on record/);
    assert.deepEqual([hub.writes, hub.releases, hub.refs], [[], [], {}]);
  }
  assert.equal(fs.existsSync(again), false);
  assert.deepEqual(asked, Array(3).fill(['9.8.7', root]));
  // Once it is out, the same command ends well and changes nothing.
  const done = at();
  await command(done, ['publish', out], mine);
  done.writes.length = 0;
  await command(done, ['check']);
  assert.deepEqual([done.writes, asked.length], [[], 3]);
});

test('the trial of a change that leaves a published version alone builds no files for it and still compares the baseline', async () => {
  const { root, g, mine } = project();
  g('tag', 'v9.8.7');
  fs.writeFileSync(path.join(root, 'other.txt'), 'later');
  g('add', '.');
  g('commit', '-qm', 'later');
  const from = [];
  const strict = { ...mine, baseline: { tag: 'v9.8.7' }, gate: () => assert.fail('a published version needs no gate'),
    build: args => { from.push(args.root); assert.equal(g('-C', args.root, 'rev-parse', 'HEAD'), g('rev-parse', 'v9.8.7')); mine.build(args); } };
  const hub = fake();
  hub.releases.push({ id: 9, draft: false, tag_name: 'v9.8.7', body: '# Thing 9.8.7\n\nNotes\n', assets: [{ id: 7, name: 'thing.zip' }] });
  hub.files[7] = Buffer.from('{"version":"9.8.7"}');
  await main(['trial'], { GITHUB_REPOSITORY: 'o/r', GITHUB_BASE_REF: 'trunk' }, { fetch: hub.fetch, recipe: strict, root });
  assert.equal(from.length, 1);
  assert.notEqual(from[0], root);
});

test('a run with a kept tag does not depend on what GitHub answers as the target of the draft', async () => {
  const hub = fake({ keepTags: true, fault: m => (m === 'PATCH' ? 'before' : undefined) });
  const mine = { ...recipe, keepsTags: true };
  await assert.rejects(publish(hub.call, mine, release, COMMIT, files, quiet));
  hub.fault = (m, u) => { if (m === 'GET' && /^\/releases\/\d+$/.test(u)) for (const r of hub.releases) r.target_commitish = 'trunk'; };
  await publish(hub.call, mine, release, COMMIT, files, quiet);
  assertPublished(hub);
  // Without a tag the target decides what is released, so there it has to be right.
  const fresh = fake();
  fresh.fault = hub.fault = (m, u) => { if (m === 'GET' && /^\/releases\/\d+$/.test(u)) for (const r of fresh.releases) r.target_commitish = 'trunk'; };
  await assert.rejects(fresh.publish(), /target_commitish/);
});

test('the trial fails when the last published release cannot be made again', async () => {
  const { root, g, mine } = project();
  g('tag', 'v9.8.7');
  const trial = published => {
    const hub = fake();
    hub.releases.push({ id: 9, draft: false, tag_name: 'v9.8.7', body: '# Thing 9.8.7\n\nNotes\n', assets: [{ id: 7, name: 'thing.zip' }] });
    hub.files[7] = Buffer.from(published);
    return main(['trial'], { GITHUB_REPOSITORY: 'o/r', GITHUB_BASE_REF: 'trunk' }, { fetch: hub.fetch, recipe: { ...mine, baseline: { tag: 'v9.8.7' } }, root });
  };
  await trial('{"version":"9.8.7"}');
  await assert.rejects(trial('other'), /no longer reproduces/);
});

test('an error cannot start a workflow command', () => {
  const failed = spawnSync(process.execPath, [path.join(__dirname, 'release.cjs'), 'check'],
    { env: { ...process.env, GITHUB_SHA: 'x', GITHUB_TOKEN: '', PATH: path.join(scratch(), '\n::warning::') }, encoding: 'utf8' });
  assert.equal(failed.status, 1);
  assert.match(failed.stderr, /^::error::.*\n$/m);
  assert.equal(escape('100%\r\n::warning::x'), '100%25%0D%0A::warning::x');
});

test('a tag or draft made by someone else is never taken over', async () => {
  const mine = { message: release.title + '\n', tagger: BOT, object: { sha: COMMIT } };
  for (const tag of [{ ...mine, object: { sha: OTHER } }, { ...mine, tagger: { name: 'A person' } }, { ...mine, message: 'other' }]) {
    const hub = fake();
    hub.refs[release.tag] = { type: 'tag', sha: 'x' };
    hub.tags.x = { sha: 'x', ...tag };
    await assert.rejects(hub.publish(), /without a published release/);
    assert.deepEqual(hub.writes, []);
  }
  const light = fake();
  light.refs[release.tag] = { type: 'commit', sha: COMMIT };
  await assert.rejects(inspect(light.call, release, COMMIT), /without a published release/);
  const draft = fake();
  draft.releases.push({ id: 99, draft: true, tag_name: release.tag, author: { login: 'person' }, assets: [] });
  await assert.rejects(draft.publish(), /Someone else's draft/);
  assert.deepEqual(draft.writes, []);
});

test('nothing is written unless every check passed for exactly this commit', async () => {
  for (const options of [{ conclusion: 'failure' }, { conclusion: 'cancelled' }, { status: 'in_progress', conclusion: null },
    { jobs: ['success', 'skipped'] }, { jobs: ['success', { name: 'By hand', conclusion: 'failure' }] },
    { jobs: [{ name: 'By hand', conclusion: 'skipped' }] }, { jobs: [] }]) {
    const hub = fake(options);
    await assert.rejects(hub.publish(), /verify\.yml/);
    assert.deepEqual(hub.writes, []);
  }
  for (const change of [{ head_sha: OTHER }, { event: 'pull_request' }, { head_branch: 'topic' }]) {
    const hub = fake();
    Object.assign(hub.runs[0], change);
    await assert.rejects(hub.publish(), /has not finished/);
  }
  const byHand = fake({ jobs: ['success', { name: 'By hand', conclusion: 'skipped' }] });
  assert.deepEqual((await requireChecks(byHand.call, recipe, COMMIT, quiet)).map(c => [c.workflow, c.id, c.jobs]), [['verify.yml', 5, ['Test']]]);
  const rerun = fake();
  rerun.runs.push({ ...rerun.runs[0], run_number: 6, conclusion: 'failure' });
  await assert.rejects(requireChecks(rerun.call, recipe, COMMIT, quiet), /ended as failure/);
});

// What GitHub answered for a macOS job of v0.84.1 that never got a machine.
const NO_MACHINE = 'The job was not acquired by Runner of type hosted even after multiple attempts';
const BUSY = 'Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.';
const idle = (id = 71, change = {}) => ({ id, name: `Mac ${id}`, conclusion: 'cancelled', runner_id: 0, runner_name: '', steps: [], ...change });
const said = { 71: [NO_MACHINE, BUSY], 72: [NO_MACHINE] };
const wait = { ...quiet, wait: 60000, restarts: 3 };
const RESTART = 'POST /actions/runs/5/rerun-failed-jobs';

test('checks that never got a machine are started again until they pass', async () => {
  const log = [];
  const hub = fake({ said, conclusion: 'failure', jobs: ['success', idle(71), idle(72)],
    later: [{ jobs: ['success', 'success', idle(72)] }, { conclusion: 'success', jobs: ['success', 'success', 'success'] }] });
  const [seen] = await requireChecks(hub.call, recipe, COMMIT, { ...wait, log: text => log.push(text) });
  assert.deepEqual([seen.attempt, seen.jobs.length], [3, 3]);
  assert.deepEqual(hub.writes, [RESTART, RESTART]);
  assert.match(log.join('\n'), /Restart 1 of at most 3 .*Mac 71, Mac 72\n[^]*Restart 2 of at most 3 .*for Mac 72\n/);
});

test('a check that ran and failed, or that a person stopped, is never started again', async () => {
  const ran = { id: 80, name: 'Test', conclusion: 'failure', runner_id: 9, runner_name: 'x', steps: [{}] };
  for (const [reason, options] of Object.entries({
    'a failed test': { jobs: ['success', ran] },
    'a failed test beside a job without a machine': { jobs: [idle(71), ran] },
    'a job that lost its machine': { jobs: ['success', idle(71, { runner_id: 9, runner_name: 'x' })] },
    'a job that was stopped halfway': { jobs: ['success', idle(71, { steps: [{}] })] },
    'a job without the word of GitHub': { jobs: ['success', idle(73)] },
    'a job that is only said to wait longer': { said: { 71: [BUSY] }, jobs: ['success', idle(71)] },
    'a job that quotes the words in a failure of its own': { said: { 71: [`Error: ${NO_MACHINE}`] }, jobs: ['success', idle(71)] },
    'a run that a person cancelled': { conclusion: 'cancelled', jobs: ['success', idle(71)] },
    'a skipped job': { jobs: [idle(71), 'skipped'] },
    'no job at all': { jobs: [] },
  })) {
    const hub = fake({ said, conclusion: 'failure', ...options });
    await assert.rejects(requireChecks(hub.call, recipe, COMMIT, wait), /ended as (failure|cancelled)\. Find out why/, reason);
    assert.deepEqual(hub.writes, [], reason);
  }
  const later = fake({ said, conclusion: 'failure', jobs: ['success', idle(71)], later: [{ jobs: ['success', ran] }] });
  await assert.rejects(requireChecks(later.call, recipe, COMMIT, wait), /Find out why/);
  assert.deepEqual(later.writes, [RESTART]);
});

test('a list of jobs with one missing is read again, and leads neither to a restart nor to a release', async () => {
  for (const [conclusion, jobs] of [['failure', ['success', idle(71)]], ['success', ['success']]]) {
    const hub = fake({ said, conclusion, jobs });
    const call = async (method, url, options) => {
      const answer = await hub.call(method, url, options);
      return url.includes('/jobs?') ? { ...answer, total_count: jobs.length + 1 } : answer;
    };
    await assert.rejects(requireChecks(call, recipe, COMMIT, { ...wait, wait: 0 }), /has not finished/);
    assert.deepEqual(hub.writes, []);
  }
});

test('restarts end at their limit and at the end of the wait, and nothing is released', async () => {
  const none = fake({ said, conclusion: 'failure', jobs: ['success', idle(71)] });
  await assert.rejects(requireChecks(none.call, recipe, COMMIT, wait), /no machine for Mac 71, also after 3 restarts\. Nothing was released/);
  assert.deepEqual(none.writes, [RESTART, RESTART, RESTART]);
  const late = fake({ said, conclusion: 'failure', jobs: ['success', idle(71)], later: [{ status: 'queued', conclusion: null }] });
  await assert.rejects(requireChecks(late.call, recipe, COMMIT, { ...wait, wait: 0 }), /verify\.yml has not finished .*Nothing was released/);
  assert.deepEqual(late.writes, [RESTART]);
});

test('an old answer after a restart is not taken for its result, and a lost answer is looked up', async () => {
  const slow = fake({ said, conclusion: 'failure', jobs: ['success', idle(71)] });
  let looks = 0;
  const call = async (method, url, options) => {
    const answer = await slow.call(method, url, options);
    if (!url.startsWith('/actions/workflows/') || !slow.writes.length) return answer;
    // GitHub shows the first attempt twice more, then the second one.
    const done = ++looks > 2;
    if (done) slow.jobs = ['success', 'success'];
    return { workflow_runs: [{ ...slow.runs[0], run_attempt: done ? 2 : 1, conclusion: done ? 'success' : 'failure' }] };
  };
  assert.equal((await requireChecks(call, recipe, COMMIT, wait))[0].attempt, 2);
  assert.deepEqual([slow.writes, looks], [[RESTART], 3]);
  for (const when of ['before', 'after']) {
    let lost = 0;
    const hub = fake({ said, conclusion: 'failure', jobs: ['success', idle(71)], later: [{ conclusion: 'success', jobs: ['success'] }],
      fault: method => method === 'POST' && lost++ === 0 ? when : undefined });
    assert.equal((await requireChecks(hub.call, recipe, COMMIT, wait))[0].attempt, 2, when);
    assert.deepEqual(hub.writes, [RESTART], when);
  }
  const refused = fake({ said, conclusion: 'failure', jobs: ['success', idle(71)] });
  const forbid = (method, url, options) => method === 'POST' ? Promise.reject(Object.assign(new Error('HTTP 403'), { final: true })) : refused.call(method, url, options);
  await assert.rejects(requireChecks(forbid, recipe, COMMIT, wait), /HTTP 403/);
});

test('every workflow is watched at once, so that one can start again while another still runs', async () => {
  const two = { ...recipe, checks: [{ workflow: 'slow.yml' }, ...recipe.checks] };
  const hub = fake({ said, conclusion: 'failure', jobs: ['success', idle(71)], later: [{ conclusion: 'success', jobs: ['success'] }] });
  const call = async (method, url, options) => {
    if (url.includes('/actions/runs/6/')) return { total_count: 1, jobs: [{ name: 'Slow', conclusion: 'success' }] };
    if (!url.includes('/slow.yml/')) return hub.call(method, url, options);
    return { workflow_runs: [{ ...hub.runs[0], id: 6, run_attempt: 1, ...(hub.writes.length ? { status: 'completed', conclusion: 'success' } : { status: 'in_progress', conclusion: null }) }] };
  };
  assert.deepEqual((await requireChecks(call, two, COMMIT, wait)).map(c => [c.workflow, c.attempt]), [['slow.yml', 1], ['verify.yml', 2]]);
});

test('only the check command starts checks again', async () => {
  const { root, head, mine } = project();
  const env = { GITHUB_SHA: head, GITHUB_REPOSITORY: 'o/r' };
  const at = () => { const hub = fake({ said, conclusion: 'failure', jobs: ['success', idle(71)], later: [{ conclusion: 'success', jobs: ['success'] }] });
    hub.runs[0].head_sha = head; return hub; };
  const command = (hub, args, own) => main(args, env, { fetch: hub.fetch, recipe: { ...mine, ...own }, root, wait: 60000, pause: 0 });
  const hub = at();
  await command(hub, ['check'], { restarts: 2 });
  assert.deepEqual(hub.writes, [RESTART]);
  const out = path.join(scratch(), 'out');
  fs.mkdirSync(out);
  fs.writeFileSync(path.join(out, 'thing.zip'), 'x');
  for (const [args, own] of [[['check'], {}], [['build', path.join(scratch(), 'made')], { restarts: 2, recordsChecks: true }], [['publish', out], { restarts: 2 }]]) {
    const other = at();
    await assert.rejects(command(other, args, own), /Find out why/, args[0]);
    assert.deepEqual(other.writes, [], args[0]);
  }
});

test('a draft that differs from what was sent is not published', async () => {
  const changes = [r => { r.body += 'x'; }, r => { r.name = 'x'; }, r => { r.tag_name = 'v0.0.1'; }, r => { r.target_commitish = OTHER; }, r => { r.assets.pop(); },
    r => { r.assets.push({ id: 1, name: 'extra' }); }, (r, hub) => { hub.files[r.assets[0].id] = Buffer.from('x'); }];
  for (const change of changes) {
    const hub = fake();
    let read = 0;
    hub.fault = (m, u) => { if (m === 'GET' && /^\/releases\/\d+$/.test(u) && !read++) change(hub.releases[0], hub); };
    await assert.rejects(hub.publish(), /The draft differs/);
    assert.deepEqual([hub.refs, hub.releases.every(r => r.draft)], [{}, true]);
  }
});

test('a published release that differs from the rebuild is reported, unless the recipe explains it', async t => {
  // Runs on a repository of its own, because a checkout may have no tags.
  const { versionFile } = recipe;
  const { root: repo, g } = project();
  g('tag', release.tag);
  const compare = async (published, differs, tools) => {
    const hub = fake();
    hub.releases.push({ id: 9, draft: false, tag_name: release.tag, body: '# Thing 9.8.7\n\nNotes\n', assets: [{ id: 7, name: 'thing.zip' }] });
    hub.files[7] = Buffer.from(published);
    const mine = { ...recipe, tools, baseline: { tag: release.tag, differs }, assets: () => ['thing.zip'],
      build: ({ root, out }) => fs.copyFileSync(path.join(root, versionFile), path.join(out, 'thing.zip')) };
    return compareBaseline(hub.call, mine, repo);
  };
  assert.equal((await compare('{"version":"9.8.7"}')).ok, true);
  assert.equal((await compare('other')).ok, false);
  const explained = await compare('other', { 'thing.zip': () => 'made by hand' });
  assert.deepEqual([explained.ok, explained.rows[1].same, explained.rows[1].explained], [true, false, 'made by hand']);
  await assert.rejects(compare('other', { 'thing.zip': () => { throw new Error('more than the time differs'); } }), /more than the time/);
  // A changed build script of the repository is what gets compared, not the one of the old version.
  fs.writeFileSync(path.join(repo, versionFile), 'changed');
  assert.equal((await compare('{"version":"9.8.7"}')).ok, true);
  assert.equal((await compare('{"version":"9.8.7"}', undefined, [versionFile])).ok, false);
});

test('the recipe fits this repository', () => {
  requireSameVersion(real, ROOT, currentVersion(real));
  assert.equal(new Set(real.assets('9.8.7')).size, real.assets('9.8.7').length);
  for (const { workflow } of real.checks) assert.ok(fs.existsSync(path.join(ROOT, '.github/workflows', workflow)), workflow);
  assert.match(fs.readFileSync(path.join(ROOT, 'docs/releasing.md'), 'utf8'), /Required reviewers/);
});

test('the workflow keeps publishing in one job on the default branch, and restarting checks and attesting in others', () => {
  const text = fs.readFileSync(path.join(ROOT, '.github/workflows/release.yml'), 'utf8').replace(/\r\n/g, '\n');
  const [head, trial, check, last, attest] = text.split(/\n  (?=(?:trial|check|publish|attest):\n)/);
  assert.match(head, new RegExp(`\\n  push:\\n    branches: \\[${real.branch}\\]\\n`));
  assert.match(head, /\npermissions:\n  contents: read\n/);
  assert.match(trial, /if: .*github\.event_name == 'pull_request'\n/);
  // Only a repository whose recipe restarts checks gives the permission for it, and only to the job that waits for them.
  // The job that signs the build provenance cannot write to the repository.
  const granted = part => part.match(/[\w-]+: write/g) || [];
  assert.deepEqual([head, trial, check, last, attest].map(granted),
    [[], [], real.restarts ? ['actions: write'] : [], ['contents: write'], ['id-token: write', 'attestations: write']]);
  // The job has to outlast the wait, and GitHub ends a job after 6 hours.
  const minutes = Number(check.match(/timeout-minutes: (\d+)/)[1]);
  assert.ok(real.wait < minutes && minutes <= 360, `${real.wait} and ${minutes}`);
  assert.match(last, /\n    environment: release\n/);
  for (const job of [check, last, attest]) assert.ok(job.includes(`github.event_name == 'push' && github.ref == 'refs/heads/${real.branch}'`));
  for (const job of [last, attest]) assert.match(job, /needs\.check\.outputs\.publish == 'true'/);
  // Without digests the release was public before, and the files built here are not the public ones.
  assert.match(last, /\n      sums: \$\{\{ steps\.publish\.outputs\.sums \}\}/);
  assert.match(attest, /needs\.publish\.outputs\.sums != ''\n/);
  // `needs` holds only the jobs that a job names itself, so the condition needs `check` here as well.
  assert.match(attest, /\n    needs: \[check, publish\]\n/);
  for (const [, action] of text.matchAll(/uses: (.+)/g)) assert.match(action, /^actions\/[a-z-]+@[0-9a-f]{40} # v/);
  // No expression may reach a shell: values go through env.
  const [commands, blocks] = [[], []];
  for (const [, command, block] of text.matchAll(/run: (.*)\n((?: {10}.*\n|\n(?= {10}))*)/g)) (command === '|' ? blocks : commands).push(command === '|' ? block : command);
  for (const command of commands) assert.match(command, /^node (--test )?\.github\/release\/release(\.test)?\.cjs[^$|>{]*("\$RUNNER_TEMP\/release")?$/);
  assert.equal(commands.length, 5);
  assert.equal(blocks.length, 1); // take the digests over
  for (const block of blocks) assert.doesNotMatch(block, /\$\{\{/);
});
