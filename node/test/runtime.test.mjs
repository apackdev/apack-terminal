// `index.js` as a consumer reaches it: installed under `node_modules` beside (or without) a platform package.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const NODE_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const MAIN = JSON.parse(fs.readFileSync(path.join(NODE_DIR, 'package.json'), 'utf8'));
const PLATFORM = `${process.platform}-${process.arch}`;
const BINARY = process.platform === 'win32' ? 'apack-terminal.exe' : 'apack-terminal';

/**
 * A project with `@apackdev/terminal` installed and, unless `platform` is null, this platform's package holding
 * `present` of the `listed` files. Answers the project and its `require` of the package.
 */
function install(t, { platform = { listed: [BINARY, 'THIRD-PARTY-NOTICES'] }, gitHead } = {}) {
  const project = fs.mkdtempSync(path.join(os.tmpdir(), 'apack-terminal-runtime-'));
  t.after(() => fs.rmSync(project, { recursive: true, force: true }));
  fs.writeFileSync(path.join(project, 'package.json'), '{"name":"probe","private":true}\n');
  const main = path.join(project, 'node_modules', '@apackdev', 'terminal');
  fs.mkdirSync(main, { recursive: true });
  fs.copyFileSync(path.join(NODE_DIR, 'index.js'), path.join(main, 'index.js'));
  fs.writeFileSync(path.join(main, 'package.json'), JSON.stringify({ ...MAIN, ...(gitHead ? { gitHead } : {}) }));
  let directory;
  if (platform !== null) {
    directory = path.join(project, 'node_modules', '@apackdev', `terminal-${PLATFORM}`);
    fs.mkdirSync(directory, { recursive: true });
    const manifest = { name: `@apackdev/terminal-${PLATFORM}`, version: MAIN.version, files: platform.listed };
    fs.writeFileSync(path.join(directory, 'package.json'), JSON.stringify(manifest));
    for (const file of platform.present ?? platform.listed) fs.writeFileSync(path.join(directory, file), file);
  }
  return { project, directory, module: createRequire(path.join(project, 'package.json'))('@apackdev/terminal') };
}

test('names this platform, its binary and its package', (t) => {
  const { module } = install(t);
  assert.equal(module.PLATFORM, PLATFORM);
  assert.equal(module.BINARY_NAME, BINARY);
  assert.equal(module.PACKAGE_NAME, `@apackdev/terminal-${PLATFORM}`);
});

test('answers the binary in the installed platform package when every file it lists is there', (t) => {
  const { module, directory } = install(t);
  assert.equal(fs.realpathSync(module.brokerDirectory()), fs.realpathSync(directory));
  assert.equal(module.brokerBinary(), path.join(module.brokerDirectory(), BINARY));
  assert.equal(module.brokerBinaryPath(), module.brokerBinary());
});

test('answers no binary when a file the platform package lists is missing', (t) => {
  const { module } = install(t, { platform: { listed: [BINARY, 'conpty.dll'], present: [BINARY] } });
  assert.equal(module.brokerBinary(), undefined);
  assert.equal(module.brokerBinaryPath(), path.join(module.brokerDirectory(), BINARY));
});

test('answers no binary when the binary itself is missing', (t) => {
  const { module } = install(t, { platform: { listed: [BINARY, 'LICENSE-MIT'], present: ['LICENSE-MIT'] } });
  assert.equal(module.brokerBinary(), undefined);
});

test('answers no binary when the platform package does not list one', (t) => {
  const { module } = install(t, { platform: { listed: ['LICENSE-MIT'] } });
  assert.equal(module.brokerBinary(), undefined);
});

test('falls back to platform default required files when the platform manifest omits files', (t) => {
  const fallback = process.platform === 'win32' ? [BINARY, 'conpty.dll', 'OpenConsole.exe'] : [BINARY];
  const presentAll = install(t, { platform: { listed: undefined, present: fallback } });
  assert.equal(presentAll.module.brokerBinary(), path.join(presentAll.module.brokerDirectory(), BINARY));

  const missingOne = install(t, { platform: { listed: undefined, present: fallback.slice(0, -1) } });
  assert.equal(missingOne.module.brokerBinary(), undefined);
});

test('answers absence, not a throw, when no platform package is installed', (t) => {
  const { module } = install(t, { platform: null });
  assert.equal(module.brokerBinary(), undefined);
  assert.equal(module.brokerBinaryPath(), undefined);
  assert.equal(module.brokerDirectory(), undefined);
});

test('a broken platform manifest is a failure, not an absence', (t) => {
  const { module, directory } = install(t);
  fs.writeFileSync(path.join(directory, 'package.json'), '{ not json');
  assert.throws(() => module.brokerBinary(), /package\.json/);
});

test('answers the commit a release packed it for, and none from a checkout', (t) => {
  assert.equal(install(t, { gitHead: 'abc123' }).module.commit, 'abc123');
  assert.equal(install(t).module.commit, undefined);
});

test('an ES module imports the same named exports', async (t) => {
  const { project, module } = install(t);
  const resolved = createRequire(path.join(project, 'package.json')).resolve('@apackdev/terminal');
  const imported = await import(pathToFileURL(resolved));
  for (const name of ['BINARY_NAME', 'PACKAGE_NAME', 'PLATFORM', 'brokerBinary', 'brokerBinaryPath', 'brokerDirectory', 'commit']) {
    assert.equal(imported[name], module[name], name);
  }
});

/**
 * What the installed package answers in another process, where `setup` has first changed what Node says of the
 * machine it is on
 */
function answersAfter(project, setup) {
  const script = `${setup}\nconst m = require('@apackdev/terminal');
    console.log(JSON.stringify({ platform: m.PLATFORM, name: m.PACKAGE_NAME, binary: m.brokerBinary() ?? null }));`;
  return JSON.parse(execFileSync(process.execPath, ['-e', script], { cwd: project, encoding: 'utf8' }));
}

const machine = (platform, arch, model) => `
  Object.defineProperty(process, 'platform', { value: ${JSON.stringify(platform)} });
  Object.defineProperty(process, 'arch', { value: ${JSON.stringify(arch)} });
  require('node:os').cpus = () => [{ model: ${JSON.stringify(model)} }];`;

test('an Intel Node under Rosetta is given the Apple silicon broker, and one on an Intel Mac none', (t) => {
  const { project } = install(t, { platform: null });
  const translated = answersAfter(project, machine('darwin', 'x64', 'VirtualApple @ 2.50GHz'));
  assert.equal(translated.platform, 'darwin-arm64');
  assert.equal(translated.name, '@apackdev/terminal-darwin-arm64');
  assert.equal(answersAfter(project, machine('darwin', 'x64', 'Intel(R) Core(TM) i7')).platform, 'darwin-x64');
  assert.equal(answersAfter(project, machine('darwin', 'arm64', 'Apple M1 Pro')).platform, 'darwin-arm64');
  assert.equal(answersAfter(project, machine('linux', 'x64', 'Apple')).platform, 'linux-x64');
});

test('a Linux package that needs glibc has no binary on musl', { skip: process.platform === 'win32' }, (t) => {
  const { project, directory } = install(t);
  const linux = path.join(path.dirname(directory), 'terminal-linux-x64');
  fs.mkdirSync(linux, { recursive: true });
  fs.writeFileSync(path.join(linux, 'apack-terminal'), '');
  const manifest = (libc) =>
    fs.writeFileSync(path.join(linux, 'package.json'), JSON.stringify({ files: ['apack-terminal'], ...(libc && { libc }) }));
  const on = (header) => `${machine('linux', 'x64', 'x')} process.report.getReport = () => ({ header: ${JSON.stringify(header)} });`;
  const [glibc, musl] = [on({ glibcVersionRuntime: '2.28' }), on({})];

  manifest(['glibc']);
  assert.equal(path.basename(answersAfter(project, glibc).binary), 'apack-terminal');
  assert.equal(answersAfter(project, musl).binary, null);
  manifest(undefined);
  assert.equal(path.basename(answersAfter(project, musl).binary), 'apack-terminal');
});

test('inside an Electron archive the binary is the one unpacked beside it', (t) => {
  const { project, directory } = install(t);
  const app = path.join(project, 'app.asar');
  fs.mkdirSync(app);
  fs.renameSync(path.join(project, 'node_modules'), path.join(app, 'node_modules'));
  const module = createRequire(path.join(app, 'package.json'))('@apackdev/terminal');
  assert.equal(module.brokerBinary(), undefined, 'the system starts no program from inside an archive');

  const relative = path.relative(project, directory);
  fs.cpSync(path.join(app, relative), path.join(project, 'app.asar.unpacked', relative), { recursive: true });
  assert.equal(module.brokerBinary(), path.join(fs.realpathSync(project), 'app.asar.unpacked', relative, BINARY));
});

test('the manifest ships the runtime entry beside the types', () => {
  assert.deepEqual(MAIN.exports['.'], { types: './index.d.ts', default: './index.js' });
  assert.equal(MAIN.main, './index.js');
  assert.ok(MAIN.files.includes('index.js'));
  assert.ok(MAIN.files.includes('index.d.ts'));
});

test('brokerBinary rejects path traversal, absolute paths, directories, and symlinks in platform manifest files', (t) => {
  for (const bad of ['../package.json', '/etc/passwd', 'subdir', '', 'nonexistent/../' + 'x', 'sub\\file']) {
    const { module, directory } = install(t);
    if (bad === 'subdir') fs.mkdirSync(path.join(directory, 'subdir'), { recursive: true });
    const manifestPath = path.join(directory, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    pkg.files = [module.BINARY_NAME, bad];
    fs.writeFileSync(manifestPath, `${JSON.stringify(pkg)}\n`);
    assert.equal(module.brokerBinary(), undefined, `must reject manifest file entry ${JSON.stringify(bad)}`);
  }

  // Directory symlink escape (`sub -> outsideDir`, `sub/secret.txt`) must be rejected on all OSes.
  {
    const { module, directory } = install(t);
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'apack-terminal-outside-'));
    t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
    fs.writeFileSync(path.join(outside, 'secret.txt'), 'secret');
    fs.symlinkSync(outside, path.join(directory, 'sub'), process.platform === 'win32' ? 'junction' : 'dir');
    const manifestPath = path.join(directory, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    pkg.files = [module.BINARY_NAME, 'sub/secret.txt'];
    fs.writeFileSync(manifestPath, `${JSON.stringify(pkg)}\n`);
    assert.equal(module.brokerBinary(), undefined, 'must reject file reached through escaping directory symlink');
  }

  // Leaf symlink escape (`BINARY_NAME -> outsideFile`) must be rejected on POSIX (and when permitted on Windows).
  if (process.platform !== 'win32') {
    const { module, directory } = install(t);
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'apack-terminal-leaf-'));
    t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
    const target = path.join(outside, 'evil-bin');
    fs.writeFileSync(target, 'evil');
    const binPath = path.join(directory, module.BINARY_NAME);
    fs.rmSync(binPath);
    fs.symlinkSync(target, binPath);
    assert.equal(module.brokerBinary(), undefined, 'must reject leaf symlink for binary');
  }

  // Valid regular file whose name starts with `..` (e.g. `..foo`) inside the package root must be accepted.
  {
    const { module, directory } = install(t);
    fs.writeFileSync(path.join(directory, '..foo'), 'ok');
    const manifestPath = path.join(directory, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    pkg.files = [module.BINARY_NAME, '..foo'];
    fs.writeFileSync(manifestPath, `${JSON.stringify(pkg)}\n`);
    assert.equal(module.brokerBinary(), fs.realpathSync(path.join(directory, module.BINARY_NAME)));
  }
});
