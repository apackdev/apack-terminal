// `release/pack.mjs`: the manifests a release packs, the guard on the platform packages' versions, and one whole
// pack read back out of its tarballs.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import zlib from 'node:zlib';

import {
  NODE_DIR,
  PLATFORMS,
  checkOptionalDependencies,
  packAll,
  packView,
  platformManifest,
  releaseUrl,
  releasedMainManifest,
  releasedViewManifest,
  tarballName,
} from '../release/pack.mjs';

const MAIN = JSON.parse(fs.readFileSync(path.join(NODE_DIR, 'package.json'), 'utf8'));
const REPO = 'spankyed/apack-terminal';
const COMMIT = '0123456789abcdef0123456789abcdef01234567';

test('the source manifest names each platform package at exactly its own version', () => {
  checkOptionalDependencies(MAIN);
  assert.deepEqual(
    Object.keys(MAIN.optionalDependencies).sort(),
    ['@apackdev/terminal-darwin-arm64', '@apackdev/terminal-linux-x64', '@apackdev/terminal-win32-x64'],
  );
});

test('the guard refuses a platform package at another version, a missing one and an unknown one', () => {
  const at = (deps) => ({ ...MAIN, optionalDependencies: deps });
  const every = Object.fromEntries(PLATFORMS.map(({ platform }) => [`@apackdev/terminal-${platform}`, MAIN.version]));
  assert.throws(() => checkOptionalDependencies(at({ ...every, '@apackdev/terminal-linux-x64': '0.0.9' })), /at 0\.0\.9/);
  const { ['@apackdev/terminal-win32-x64']: _, ...missing } = every;
  assert.throws(() => checkOptionalDependencies(at(missing)), /win32-x64 is missing/);
  assert.throws(() => checkOptionalDependencies(at({ ...every, '@apackdev/terminal-linux-arm64': MAIN.version })), /linux-arm64 is not/);
  assert.throws(() => checkOptionalDependencies({ ...MAIN, optionalDependencies: undefined }), /missing/);
});

test('names a tarball as npm pack does, and its release URL by commit', () => {
  assert.equal(tarballName('@apackdev/terminal-win32-x64', '0.1.0'), 'apackdev-terminal-win32-x64-0.1.0.tgz');
  assert.equal(tarballName('@apackdev/terminal', '0.1.0'), 'apackdev-terminal-0.1.0.tgz');
  assert.equal(
    releaseUrl(REPO, COMMIT, 'x.tgz'),
    `https://github.com/spankyed/apack-terminal/releases/download/bin-${COMMIT}/x.tgz`,
  );
});

test("a platform's manifest is the main package's version, installed on its os and cpu alone", () => {
  const linux = PLATFORMS.find(({ platform }) => platform === 'linux-x64');
  const manifest = platformManifest(MAIN, linux, ['apack-terminal', 'LICENSE-MIT'], COMMIT);
  assert.equal(manifest.name, '@apackdev/terminal-linux-x64');
  assert.equal(manifest.version, MAIN.version);
  assert.deepEqual(manifest.os, ['linux']);
  assert.deepEqual(manifest.cpu, ['x64']);
  assert.deepEqual(manifest.libc, ['glibc']);
  assert.deepEqual(manifest.files, ['apack-terminal', 'LICENSE-MIT']);
  assert.equal(manifest.license, MAIN.license);
  assert.equal(manifest.gitHead, COMMIT);
  assert.deepEqual(manifest.publishConfig, { access: 'public' });
  const mac = platformManifest(MAIN, PLATFORMS.find(({ platform }) => platform === 'darwin-arm64'), [], COMMIT);
  assert.equal(mac.libc, undefined);
});

test('the released main manifest names each platform package by its release URL, and runs nothing', () => {
  const released = releasedMainManifest(MAIN, REPO, COMMIT);
  for (const { platform } of PLATFORMS) {
    const name = `@apackdev/terminal-${platform}`;
    assert.equal(released.optionalDependencies[name], releaseUrl(REPO, COMMIT, tarballName(name, MAIN.version)));
  }
  assert.equal(released.gitHead, COMMIT);
  assert.equal(released.scripts, undefined);
  assert.equal(released.version, MAIN.version);
  assert.deepEqual(released.exports, MAIN.exports);
  assert.throws(() => releasedMainManifest({ ...MAIN, optionalDependencies: {} }, REPO, COMMIT), /missing/);
});

function mktemp(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Every platform's release assets, as `binaries.yml` collects them; `except` leaves one out */
function assets(t, except) {
  const files = mktemp(t, 'apack-terminal-assets-');
  for (const { platform, binary, beside } of PLATFORMS) {
    for (const file of [binary, ...beside, 'LICENSE-MIT', 'LICENSE-APACHE', 'THIRD-PARTY-NOTICES']) {
      if (`${platform}__${file}` !== except) fs.writeFileSync(path.join(files, `${platform}__${file}`), file, { mode: 0o644 });
    }
  }
  return files;
}

function tarEntryMode(tarball, targetName) {
  const tar = zlib.gunzipSync(fs.readFileSync(tarball));
  let offset = 0;
  let paxPath = null;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const prefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const name = paxPath ?? (prefix ? `${prefix}/${rawName}` : rawName);
    const modeOctal = header.subarray(100, 108).toString('ascii').replace(/\0.*$/, '').trim();
    const sizeOctal = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
    const typeFlag = String.fromCharCode(header[156]);
    const size = sizeOctal ? parseInt(sizeOctal, 8) : 0;
    const bodyStart = offset + 512;
    if (typeFlag === 'x') {
      const pax = tar.subarray(bodyStart, bodyStart + size).toString('utf8');
      const match = pax.match(/^\d+ path=(.+)\n/m);
      paxPath = match ? match[1] : null;
    } else if (typeFlag !== 'g') {
      paxPath = null;
      if (name === targetName) return parseInt(modeOctal, 8);
    }
    offset = bodyStart + Math.ceil(size / 512) * 512;
  }
  throw new Error(`${targetName} not found in ${tarball}`);
}

function unpack(t, tarball) {
  const into = mktemp(t, 'apack-terminal-unpacked-');
  // Stream the tarball over stdin (`-f -`) so GNU tar (MSYS2/Git Bash on Windows) never
  // misinterprets Windows drive letters (`C:\...`) as remote host specs.
  const ran = spawnSync('tar', ['-xzf', '-', '-C', into], { input: fs.readFileSync(tarball) });
  assert.equal(ran.status, 0, String(ran.stderr));
  return path.join(into, 'package');
}

test('packs every platform package and the main package, read back out of their tarballs', (t) => {
  const out = mktemp(t, 'apack-terminal-packed-');
  const tarballs = packAll({ commit: COMMIT, files: assets(t), out, repo: REPO });
  assert.deepEqual(
    tarballs.map((file) => path.basename(file)),
    [...PLATFORMS.map(({ platform }) => tarballName(`@apackdev/terminal-${platform}`, MAIN.version)), tarballName(MAIN.name, MAIN.version)],
  );

  for (const [index, { platform, binary, beside }] of PLATFORMS.entries()) {
    const unpacked = unpack(t, tarballs[index]);
    const manifest = JSON.parse(fs.readFileSync(path.join(unpacked, 'package.json'), 'utf8'));
    assert.equal(manifest.name, `@apackdev/terminal-${platform}`);
    assert.equal(manifest.files[0], binary);
    for (const file of [binary, ...beside, 'LICENSE-MIT', 'LICENSE-APACHE', 'THIRD-PARTY-NOTICES']) {
      assert.ok(fs.existsSync(path.join(unpacked, file)), `${platform} holds ${file}`);
    }
    if (process.platform !== 'win32') {
      assert.equal(
        tarEntryMode(tarballs[index], `package/${binary}`) & 0o111,
        0o111,
        `${platform}'s binary is executable in the ustar header`,
      );
    }
  }

  const main = unpack(t, tarballs.at(-1));
  const manifest = JSON.parse(fs.readFileSync(path.join(main, 'package.json'), 'utf8'));
  assert.deepEqual(manifest.optionalDependencies, releasedMainManifest(MAIN, REPO, COMMIT).optionalDependencies);
  for (const file of MAIN.files) assert.ok(fs.existsSync(path.join(main, file)), `the main package holds ${file}`);
});

test('refuses to pack a platform missing a file it must hold', (t) => {
  const out = mktemp(t, 'apack-terminal-packed-');
  assert.throws(() => packAll({ commit: COMMIT, files: assets(t, 'win32-x64__conpty.dll'), out, repo: REPO }), /win32-x64__conpty\.dll/);
  assert.throws(() => packAll({ commit: COMMIT, files: assets(t, 'linux-x64__apack-terminal'), out, repo: REPO }), /linux-x64__apack-terminal/);
  assert.throws(() => packAll({ commit: COMMIT, files: assets(t, 'darwin-arm64__LICENSE-MIT'), out, repo: REPO }), /darwin-arm64__LICENSE-MIT/);
  assert.throws(() => packAll({ commit: COMMIT, files: assets(t, 'linux-x64__LICENSE-APACHE'), out, repo: REPO }), /linux-x64__LICENSE-APACHE/);
});

test('packs @apackdev/terminal-view with gitHead stamped and refuses missing built assets or version drift', (t) => {
  const fakeView = mktemp(t, 'apack-terminal-view-');
  fs.mkdirSync(path.join(fakeView, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(fakeView, 'dist', 'index.js'), 'export const TerminalView = () => {};\n');
  fs.writeFileSync(path.join(fakeView, 'dist', 'index.d.ts'), 'export declare const TerminalView: () => void;\n');
  fs.writeFileSync(path.join(fakeView, 'README.md'), '# view\n');
  const viewPkg = {
    name: '@apackdev/terminal-view',
    version: MAIN.version,
    type: 'module',
    main: './dist/index.js',
    types: './dist/index.d.ts',
    files: ['dist', 'README.md'],
    scripts: { build: 'vite build' },
    devDependencies: { vite: '^7.0.0' },
  };
  fs.writeFileSync(path.join(fakeView, 'package.json'), `${JSON.stringify(viewPkg, null, 2)}\n`);

  const released = releasedViewManifest(viewPkg, COMMIT);
  assert.equal(released.gitHead, COMMIT);
  assert.equal(released.scripts, undefined);
  assert.equal(released.devDependencies, undefined);

  const out = mktemp(t, 'apack-terminal-view-packed-');
  const viewTarball = packView({ commit: COMMIT, viewDir: fakeView, out });
  assert.equal(path.basename(viewTarball), tarballName('@apackdev/terminal-view', MAIN.version));

  // Relative `out` path must resolve against `process.cwd()` (not the temp staging dir deleted in `finally`).
  // Chdir into an OS temp dir so `out: 'rel-sub'` stays strictly relative on multi-drive Windows CI
  // without ever creating temp directories inside the tracked repository checkout.
  const relCwd = mktemp(t, 'apack-terminal-view-relcwd-');
  const prevCwd = process.cwd();
  process.chdir(relCwd);
  let relTarball;
  try {
    const relOut = 'rel-sub';
    assert.ok(!path.isAbsolute(relOut));
    relTarball = packView({ commit: COMMIT, viewDir: fakeView, out: relOut });
    assert.equal(path.dirname(relTarball), path.resolve(relOut));
  } finally {
    process.chdir(prevCwd);
  }
  assert.ok(fs.existsSync(relTarball), `relative out tarball must exist after staging cleanup: ${relTarball}`);
  const unpacked = unpack(t, viewTarball);
  const manifest = JSON.parse(fs.readFileSync(path.join(unpacked, 'package.json'), 'utf8'));
  assert.equal(manifest.gitHead, COMMIT);
  assert.equal(manifest.version, MAIN.version);
  assert.equal(manifest.scripts, undefined);
  assert.ok(fs.existsSync(path.join(unpacked, 'dist', 'index.js')));
  assert.ok(fs.existsSync(path.join(unpacked, 'dist', 'index.d.ts')));

  // Version drift between node/package.json and view/package.json must fail packAll
  fs.writeFileSync(path.join(fakeView, 'package.json'), `${JSON.stringify({ ...viewPkg, version: '0.0.1' })}\n`);
  assert.throws(
    () => packAll({ commit: COMMIT, files: assets(t), out, repo: REPO, viewDir: fakeView }),
    /view\/package\.json is at 0\.0\.1/,
  );

  // Missing built dist/index.d.ts and dist/index.js must fail packView
  fs.writeFileSync(path.join(fakeView, 'package.json'), `${JSON.stringify(viewPkg)}\n`);
  fs.rmSync(path.join(fakeView, 'dist', 'index.d.ts'));
  assert.throws(() => packView({ commit: COMMIT, viewDir: fakeView, out }), /dist\/index\.d\.ts/);
  fs.writeFileSync(path.join(fakeView, 'dist', 'index.d.ts'), 'export {};\n');
  fs.rmSync(path.join(fakeView, 'dist', 'index.js'));
  assert.throws(() => packView({ commit: COMMIT, viewDir: fakeView, out }), /dist\/index\.js/);
});

test('quoteCmdArg safely escapes Windows trailing backslashes and %VAR% and rejects illegal cmd chars', async () => {
  const { quoteCmdArg } = await import('../release/pack.mjs');
  assert.equal(quoteCmdArg('C:\\'), '"C:\\\\"');
  assert.equal(quoteCmdArg('C:\\tmp\\%TEMP%\\out'), '"C:\\tmp\\\\"^%"TEMP"^%"\\out"');
  assert.equal(quoteCmdArg('C:\\work\\%20 dir\\out\\'), '"C:\\work\\\\"^%"20 dir\\out\\\\"');
  for (const bad of ['foo"bar&calc', 'C:\\dir\\!PATH!\\out', 'line1\nline2', 'line1\rline2', 'nul\0byte']) {
    assert.throws(() => quoteCmdArg(bad), /unsafe Windows cmd\.exe argument/);
  }
});

test('packAll rejects empty suffix, package.json collision, unsafe filenames, symlinks, and case duplicates', async (t) => {
  const { assertPortablePackageFilename } = await import('../release/pack.mjs');
  for (const unsafe of [
    '.',
    '..',
    '.\\package.json',
    '..\\evil.dll',
    'a/b',
    'foo:stream',
    'foo*bar',
    'a?b',
    'a<b',
    'a>b',
    'a"b',
    'a|b',
    'CON.txt',
    'foo. ',
    'a\0b',
  ]) {
    assert.throws(() => assertPortablePackageFilename('assets', 'win32-x64__', unsafe), /unsafe filename/);
  }
  assert.throws(() => assertPortablePackageFilename('assets', 'win32-x64__', ''), /empty suffix/);
  assert.throws(
    () => assertPortablePackageFilename('assets', 'win32-x64__', 'PACKAGE.JSON'),
    /collides with generated package\.json/,
  );

  const dir1 = assets(t);
  fs.writeFileSync(path.join(dir1, `${PLATFORMS[0].platform}__`), 'empty-suffix');
  assert.throws(
    () => packAll({ commit: COMMIT, files: dir1, out: mktemp(t, 'apack-terminal-out-'), repo: REPO }),
    /empty suffix/,
  );

  const dir2 = assets(t);
  fs.writeFileSync(path.join(dir2, `${PLATFORMS[0].platform}__package.json`), '{}');
  assert.throws(
    () => packAll({ commit: COMMIT, files: dir2, out: mktemp(t, 'apack-terminal-out-'), repo: REPO }),
    /collides with generated package\.json/,
  );

  // On POSIX, `.` / `..` / backslashes / symlinks / case-differing duplicates are legal on disk and must be refused.
  if (process.platform !== 'win32') {
    for (const unsafe of ['.', '..', '.\\package.json', '..\\evil.dll', 'foo:stream']) {
      const dir = assets(t);
      fs.writeFileSync(path.join(dir, `${PLATFORMS[0].platform}__${unsafe}`), 'x');
      assert.throws(
        () => packAll({ commit: COMMIT, files: dir, out: mktemp(t, 'apack-terminal-out-'), repo: REPO }),
        /unsafe filename/,
      );
    }

    const dirSym = assets(t);
    const outside = mktemp(t, 'apack-terminal-symtarget-');
    const symTarget = path.join(outside, 'host-secret');
    fs.writeFileSync(symTarget, 'secret');
    fs.symlinkSync(symTarget, path.join(dirSym, `${PLATFORMS[0].platform}__extra.txt`));
    assert.throws(
      () => packAll({ commit: COMMIT, files: dirSym, out: mktemp(t, 'apack-terminal-out-'), repo: REPO }),
      /not a regular file/,
    );

    // Case-insensitive duplicate check (runs on case-sensitive filesystems such as Linux CI).
    const dirDup = assets(t);
    const aPath = path.join(dirDup, `${PLATFORMS[0].platform}__extra.dll`);
    const bPath = path.join(dirDup, `${PLATFORMS[0].platform}__EXTRA.DLL`);
    fs.writeFileSync(aPath, 'a');
    if (!fs.existsSync(bPath)) {
      fs.writeFileSync(bPath, 'b');
      assert.throws(
        () => packAll({ commit: COMMIT, files: dirDup, out: mktemp(t, 'apack-terminal-out-'), repo: REPO }),
        /case-insensitive duplicate/,
      );
    }
  }
});
