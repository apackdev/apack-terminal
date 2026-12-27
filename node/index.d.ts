/**
 * `@apackdev/terminal`: locates the platform-specific `apack-terminal` v2 broker binary shipped in
 * `@apackdev/terminal-<platform>`.
 *
 * For the TypeScript v2 binary protocol codec, `TerminalClient`, `BrokerSessionSource`, `TerminalView`,
 * `CanvasPainter`, and `WebGL2AtlasPainter`, import from `@apackdev/terminal-view`.
 */

/**
 * The platform whose broker this machine runs, which is how the platform packages are named: Node's
 * `${process.platform}-${process.arch}`, except `darwin-arm64` for an Intel Node that Rosetta runs on Apple silicon.
 * npm installs packages for the Node it runs under, so such a project installs with `npm install --cpu=arm64`.
 */
export declare const PLATFORM: string;

/** What the broker's binary is called on this platform: `apack-terminal.exe` on Windows, else `apack-terminal` */
export declare const BINARY_NAME: string;

/** The package holding this platform's broker, `@apackdev/terminal-<PLATFORM>`, whether or not one is built for it */
export declare const PACKAGE_NAME: string;

/** The apack-terminal commit whose release this package was packed for; `undefined` when packed from a checkout */
export declare const commit: string | undefined;

/**
 * The broker binary's path, or `undefined` when there is none to run: no package for this platform is installed,
 * its binary needs another C library (the Linux one needs glibc), or not every file that package lists is there.
 *
 * In an Electron app packed into an `.asar` archive this is the path in the `.asar.unpacked` directory beside it,
 * since the system starts no program from inside an archive: unpack `@apackdev/terminal-*` (electron-builder's
 * `asarUnpack`, Electron Forge's `asar.unpack`).
 */
export declare function brokerBinary(): string | undefined;

/** Where the binary is in this platform's installed package, whether or not the file is; `undefined` with no package */
export declare function brokerBinaryPath(): string | undefined;

/** The directory holding this platform's files (the binary and what ships beside it); `undefined` with no package */
export declare function brokerDirectory(): string | undefined;
