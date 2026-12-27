// Where the broker binary this package installed is, asked of the platform package that holds it.
//
// **One package per platform, installed by `os` and `cpu`.** `@apackdev/terminal` names
// `@apackdev/terminal-<platform>` for each platform the broker is built for as an optional dependency, and each of
// those declares the `os` and `cpu` it runs on, so npm installs the one this machine is and skips the others. That
// package holds the release build of one commit and the files it is shipped with (on Windows the ConPTY the binary
// loads from its own directory, and on every platform the notices its licenses ask a redistribution to carry).
//
// CommonJS so that `require`, `createRequire` and `import` all reach it: Node gives an ES module this file's named
// exports.
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

/**
 * Whether this is an Intel build of Node that Rosetta runs on an Apple silicon Mac, where the arm64 broker runs too
 * and no x64 one is built. Rosetta names the processor `VirtualApple`; an Intel Mac names an Intel one.
 */
const TRANSLATED =
  process.platform === 'darwin' && process.arch === 'x64' && os.cpus().some(({ model }) => model.includes('Apple'));

/** The platform whose broker this machine runs, in Node's names for it, which is how the platform packages are named */
const PLATFORM = `${process.platform}-${TRANSLATED ? 'arm64' : process.arch}`;

/** What the broker's binary is called on this platform */
const BINARY_NAME = process.platform === 'win32' ? 'apack-terminal.exe' : 'apack-terminal';

/** The package that holds this platform's broker, whether or not this platform has one */
const PACKAGE_NAME = `@apackdev/terminal-${PLATFORM}`;

/**
 * The apack-terminal commit whose release this package was packed for, or `undefined` for a package packed from
 * a checkout: the release's tarball carries it as `gitHead`, and its optional dependencies are that commit's
 * platform tarballs (`node/release/pack.mjs`).
 */
const commit = require('./package.json').gitHead;

/** The installed platform package's manifest and directory, or `undefined` when it is not installed */
function installed() {
  let manifestPath;
  try {
    manifestPath = require.resolve(`${PACKAGE_NAME}/package.json`);
  } catch (error) {
    if (error && error.code === 'MODULE_NOT_FOUND') return undefined;
    throw error;
  }
  return {
    manifest: JSON.parse(fs.readFileSync(manifestPath, 'utf8')),
    // Electron reads files inside an `.asar` archive, but the system starts no program from one: what was left
    // unpacked for that is in the directory beside it
    directory: path.dirname(manifestPath).replace(/\.asar(?=[\\/])/, '.asar.unpacked'),
  };
}

/** The directory holding this platform's files, or `undefined` when its package is not installed */
function brokerDirectory() {
  const found = installed();
  return found && found.directory;
}

/** Where the binary is in this platform's installed package, whether or not the file is there */
function brokerBinaryPath() {
  const directory = brokerDirectory();
  return directory && path.join(directory, BINARY_NAME);
}

/**
 * Whether this system's C library is one the package's binary can run on. The Linux broker needs glibc, and its
 * package says so (`libc`), but an npm that doesn't read that field installs it on Alpine's musl as well.
 */
function runsOnThisLibc(manifest) {
  if (process.platform !== 'linux' || !Array.isArray(manifest.libc)) return true;
  // The report otherwise looks up the name of every address this process is connected to, and waits for it
  const { excludeNetwork } = process.report;
  process.report.excludeNetwork = true;
  const { glibcVersionRuntime } = process.report.getReport().header;
  process.report.excludeNetwork = excludeNetwork;
  return manifest.libc.includes(glibcVersionRuntime === undefined ? 'musl' : 'glibc');
}

/** Whether `file`, as a package's manifest lists it, is a regular file inside the package's `directory` */
function isSafePackageFile(directory, file) {
  if (
    typeof file !== 'string' ||
    file.length === 0 ||
    file.includes('\0') ||
    file.includes('\\') ||
    path.isAbsolute(file) ||
    file.split('/').some((seg) => seg === '..')
  ) {
    return false;
  }
  try {
    const realRoot = fs.realpathSync(directory);
    const full = path.resolve(realRoot, file);
    if (!fs.lstatSync(full).isFile()) return false;
    const realFull = fs.realpathSync(full);
    const rel = path.relative(realRoot, realFull);
    return rel.length > 0 && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
  } catch {
    return false;
  }
}

/**
 * The broker binary, or `undefined` when there is none to run: this platform has no package (none is built for it,
 * or the install skipped optional dependencies), its binary needs another C library, or not every file its package
 * lists is there. All of them, since the Windows broker requires its bundled ConPTY (`conpty.dll` and
 * `OpenConsole.exe`) beside the executable and refuses to start without it.
 */
function brokerBinary() {
  const found = installed();
  if (found === undefined || !runsOnThisLibc(found.manifest)) return undefined;
  const fallback = process.platform === 'win32' ? [BINARY_NAME, 'conpty.dll', 'OpenConsole.exe'] : [BINARY_NAME];
  const files = Array.isArray(found.manifest.files) ? found.manifest.files : fallback;
  if (!files.includes(BINARY_NAME)) return undefined;
  return files.every((file) => isSafePackageFile(found.directory, file))
    ? path.join(found.directory, BINARY_NAME)
    : undefined;
}

module.exports = { BINARY_NAME, PACKAGE_NAME, PLATFORM, brokerBinary, brokerBinaryPath, brokerDirectory, commit };
