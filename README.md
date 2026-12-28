# AppInspect

A desktop app for analysing iOS and macOS binaries. Open an IPA, DEB, macOS .app bundle, .xcframework, bare Mach-O/dylib, static library, dyld_shared_cache, or a folder and inspect its internals — headers, strings, classes, symbols, entitlements, security findings, and more.

Cross-platform for macOS, Windows, and Linux. Built with Electron and TypeScript. All analysis runs locally, offline, with no network requests.

## Features

### File format support

- **IPA** — extracts the app bundle, discovers the main executable plus embedded frameworks, app extensions, Watch apps and App Clips
- **macOS .app** — supports macOS app bundles (`.app/Contents/MacOS/` layout), discovers main executable, helper binaries, versioned frameworks, and plugins
- **Electron .app** — parses bundled `Resources/app.asar` as a read-only virtual filesystem for browsing, previewing and extracting files, with `package.json`, fuses, ASAR header integrity, source maps, archive secrets and a Size treemap breakdown. Fuses are validated against default/secure states, unsupported Electron majors are flagged, and ASAR integrity covers the header hash only. Full analysis needs a macOS `.app`; ASAR/fuse/metadata work cross-platform, but PE/ELF executables and runtime-fetched JavaScript are not analysed
- **DEB** — extracts Debian packages (jailbreak tweaks), parses package metadata, discovers dylibs and bundle binaries
- **Mach-O / dylib** — analyses bare binaries directly (32-bit and 64-bit, fat/universal)
- **Static library (`.a`)** — extracts the archive's object files (thin or universal) and lets you switch between them; relocations are applied so classes, Swift types, conformances and string references resolve as in a linked binary
- **XCFramework** — opens `.xcframework` directories or zipped ones (e.g. SwiftPM binary targets), lists every platform slice from `Info.plist`, and lets you switch between the dynamic slices and the object files of static-library slices
- **dyld_shared_cache** — opens the system libraries of iOS, macOS and watchOS: pick one or more from the list, and each is rebuilt as a standalone Mach-O with its pointers, imports, Objective-C names and local symbols restored. Reads caches of every release from iOS 6 on, in one file or split into sub-caches, which have to be in the same folder
- **Folder** — scans any directory for Mach-O binaries (extensionless executables, dylibs, and binaries inside `.app`/`.framework` bundles) and extracts any `.deb` packages and static libraries found inside; every discovered binary is selectable

File type is detected automatically by magic bytes.

### Analysis tabs

| Tab | Description |
|-----|-------------|
| **Overview** | Mach-O header summary, binary hardening status (PIE, ARC, stack canaries, encryption, stripped), build version, UUID, team ID, detected frameworks |
| **Strings** | All embedded strings with section attribution and file offsets, including inline Swift small strings from constant data and code immediates, and the functions that use each one, which open in Symbols or Hex. Further views list the localisation strings of `.lproj` bundles, and **Endpoints**: URLs in the binary and the bundle's text files grouped by host, URL schemes and associated domains |
| **Headers** | Mach-O header fields, fat architecture list, full load command dump |
| **Libraries** | Linked frameworks and dylibs with version info and weak-linking flags. Interactive force-directed dependency graph view showing inter-binary relationships, with pan/zoom, node dragging, and category filtering |
| **Symbols** | Exported, imported, and local symbols with addresses. Swift symbols are demangled for display, with the raw name shown alongside and searchable |
| **Objective-C** | Classes with superclasses, decoded methods (split into instance and class methods), instance variables (type + offset), and instance and class properties (decoded type and attributes), plus categories (`__objc_catlist`) resolved to their target class — including categories on external classes named via the import table — and a full protocol detail view (required/optional instance/class methods). Class names and block signatures, which method lists leave out, come from protocols and properties where they are declared. Syntax-highlighted signatures, per-member detail sidebar with Logos hook generation for methods and extra facts (offset, backing ivar) for ivars and properties, protocol conformances per class, and back/forward navigation history |
| **Swift** | Swift 5 runtime metadata: classes, structs and enums with modules, nesting, superclasses, stored properties, demangled field types and conformances (including standard-library conformances via binds/rebases). Vtables and symbols provide method addresses; protocols expose requirements and defaults; conformances resolve witness tables, lazy accessors and associated-type witnesses. Class metadata adds instance/class sizes and field offsets. Some enum cases and existential-shape references remain untyped. Filter by kind, module or method name |
| **Signing** | Who signed the binary and with what kind of certificate, hardened runtime, and the type, expiry and device count of its provisioning profile. Below it, the entitlements (parsed key/value, with a toggle to the raw embedded XML), or those of the profile when the signature has none. Signatures are not verified |
| **Info.plist** | Key-facts summary at the top (bundle metadata, device family, supported platforms, privacy strings, ATS exceptions) above the full searchable key/value tree |
| **Electron** | Electron-only, shown when the bundle ships an `app.asar` or the Electron Framework: archive browser that shares the same file browser as the Files tab (path search, sorting, per-row sizes, unpacked/link/executable badges, resizable split preview), plus package facts — Electron version (including upstream support status), fuses with their default/secure states, ASAR header integrity (header hash only), missing/unsupported integrity entries, `package.json`, shipped source maps and native addons. The Export button extracts the whole archive to a folder you pick |
| **Hooks** | Jailbreak hook framework detection — Substrate, Libhooker, Dobby, fishhook, Substitute, ObjC swizzling (dylibs only) |
| **Security** | Credential leak scanning, weak crypto, unsafe APIs, dangerous syscalls, jailbreak detection (apps, paths and libraries of jailbreaks, and system calls made beside them), code that blocks debuggers, libraries that can be loaded from a folder outside the app, binary hardening assessment (issues only), leaked debug artifacts (DWARF, debug symbols, developer source paths, shipped source maps / Swift module interfaces / symbol maps), bundle file scanning (JS bundles, configs), iOS privacy manifests (summary, and required-reason APIs a binary uses without declaring), and Electron findings split into `electron-fuses`, `electron-renderer`, `electron-csp`, `electron-integrity`, `electron-runtime` and `electron-version` (minified `!0`/`!1` prefs, `<webview>` attributes, the nodeIntegration + contextIsolation RCE combo; vendored matches reported as info; missing/weak CSP meta tags in shipped HTML; fuse states including `removed`; ASAR header integrity status; end-of-support Electron majors; runtime API misuse: blindly trusted TLS certificates, permissive permission handlers, unvalidated `shell.openExternal` / window opening, and over-exposed `ipcRenderer`; dangerous Chromium/Electron command-line switches and debug flags; remote content loaded over cleartext HTTP) |
| **Hex** | Raw hex viewer with virtual scrolling for large binaries. Segment/section region picker, go-to offset, hex/decimal offset toggle. Dual-mode search (hex bytes or text) with match highlighting and navigation |
| **Files** | Bundle file tree with search (plain text or safe regex, case sensitivity), sortable by name, size or modification time in either direction, with per-row sizes and modification times, plus a split preview pane for text, images and binaries — syntax highlighting, Beautify, image zoom/pan and full-content loading where applicable. Context menu for copy path/name, show in Finder/File Manager/Explorer and open file; double-click opens the real file (IPA/DEB/folder) |
| **Size** | Where the binary's bytes go, as **Modules** (Swift modules, ObjC prefixes, C++ namespaces, Kotlin packages, well-known C libs, expandable to largest functions), **Sections** (per-segment, `__LINKEDIT` split into tables/signature/fixups/export trie), and **Blocks**, a treemap of every bundle file with the active binary broken into modules and overhead. Right-click a block to hide it, use **Reset** to bring everything back, and Ctrl/Cmd+Z to undo the last hide. Export PNG saves the view at 6000×4000 with every visible block labelled. Attribution is heuristic, based on symbol table, export trie, ObjC methods, and function starts |
| **Compare** | What changed between the open file and another version of it, picked from the other open files or from disk, or between two binaries of an open folder: totals of what was added, removed, changed and renamed, then every difference by binary and section, with old and new values and changed members. Filter by kind of change, binary or section, search, and swap which side is the old one |

### Other capabilities

- **Tabbed multi-file sessions** — open multiple files simultaneously in separate tabs, each with independent analysis state (scroll position, filters, search, and tree expansions are per tab)
- **Multi-binary switching** — select between main app, frameworks, extensions, Watch apps, App Clips, multiple dylibs in a DEB, the chosen libraries of a dyld_shared_cache, or every binary found in a folder
- **Cross-binary search** — search Objective-C classes and methods, Swift types, strings, symbols, or libraries across all binaries in a container at once
- **Fat binary architecture selector** — choose which slice to analyse in universal binaries
- **Jailbreak tweak detection** — identifies binaries linking hooking frameworks (Substrate, Libhooker, Substitute, ElleKit) and marks them as tweaks in the dependency graph
- **FairPlay encryption detection** — warns when a binary is still encrypted (App Store builds) and leaves name-based sections (strings, Objective-C, Swift) empty rather than showing ciphertext
- **Unreadable data** — a tab whose data could not be read, for example because the file is damaged, says so and why instead of looking empty. The JSON export and MCP server list the same under `errors`, and the CLI prints warnings to stderr
- **App framework detection** — identifies cross-platform frameworks (React Native, Expo, Flutter, Cordova, Capacitor, Xamarin/.NET MAUI, Kotlin Multiplatform, NativeScript, Titanium, Qt, Electron) and game engines (Unity, Unreal Engine, Godot, Cocos2d, GameMaker, Solar2D), plus linked system frameworks (SwiftUI, UIKit, ARKit, Metal, SceneKit, SpriteKit, RealityKit, GameKit, AppKit)
- **Security scan** — 20+ credential/secret patterns (AWS, GitHub, Stripe, SendGrid, Twilio, Slack, Discord webhooks, Azure Storage, Supabase `service_role`, Google/Firebase, OpenAI, Anthropic, JWTs, bearer tokens, private keys including PKCS#8, OpenSSH, encrypted and PGP, database URIs, hardcoded passwords), also checks base64-encoded text (including secrets embedded in larger blobs and double encoding), dedupes findings and caps each category with an "N omitted" note so a bundled SDK cannot flood the report, and scans bundle files (JS bundles, JSON configs, `.pem`/`.key`/`.p8` key files). Evidence is capped per pattern to bound how much of a secret reaches reports. Flags leaked build artifacts: DWARF debug info and retained debug symbols, developer source paths embedded in strings, and shipped source maps / Swift module interfaces / bitcode symbol maps. For Electron bundles it also flags runtime API misuse, dangerous command-line switches and debug flags, and remote content loaded over cleartext HTTP
- **Function attribution** — security findings show which function references the flagged string (xref analysis for ARM64, ARM32/THUMB, x86_64, and x86, runs lazily only when needed)
- **Cross-tab security references** — click a finding's function name, source path, string offset, or Electron fuse to jump to the matching item in Symbols, Files, Strings (falling back to Hex), Electron, or the Overview hardening card; right-click a reference to copy it
- **Version diff** — compare two versions of an app or binary in the Compare tab or from the [CLI](#comparing-two-versions) or [MCP server](#available-tools): libraries, strings, symbols, Objective-C and Swift types down to their members, entitlements, Info.plist, hardening, hooks, security findings, files and size, for every binary in the package. Types an obfuscator renamed are matched by structure, so they show as likely renamed rather than as removed and added
- **JSON export** — export all analysis data or just the sections you tick, filename derived from the analysed app
- **ObjC header export** — write a `.h` file for every class, category (`Class+Category.h`), and protocol in the active binary to a folder of your choice, or for every binary at once from the [CLI](#exporting-headers) or [MCP server](#available-tools), with properties, instance variables, and methods reconstructed, system framework imports, and forward declarations
- **Drag-and-drop** — drop files or folders onto the window to start analysis
- **Search** — per-tab search with regex support and case-sensitivity toggle (Ctrl+F / Cmd+F)
- **Settings** — configurable options including multi-binary scanning, plus cache size and a **Clear cache** button (entries used by open files are kept)
- **Keyboard navigation** — Ctrl/Cmd+F for search, Ctrl+Tab to cycle file tabs, Alt+1-9 for section tabs, arrow keys in sidebar and lists
- **Copy from context menus** — right-click a table cell, list row, JSON tree value, key/value row, or tag to copy it; explicit Copy buttons copy on click. Every copy shows a confirmation toast

## Setup & Building

### Prerequisites

- [Bun](https://bun.sh) (v1.0+) — JavaScript runtime and package manager
- [Node.js](https://nodejs.org) (v18+) — required by Electron

### Install dependencies

```bash
bun install
```

### Run in development

```bash
bun start
```

This builds all sources and launches the Electron app.

### Build steps (manual)

```bash
# Build everything
bun run build

# Or individually:
bun run build:main       # Main process (TypeScript → dist/main/)
bun run build:preload    # Preload script (TypeScript → dist/preload/)
bun run build:renderer   # Renderer bundle (TypeScript → dist/renderer/)
bun run build:css        # Concatenate stylesheets into dist/renderer/index.css
bun run build:mcp        # MCP server (TypeScript → dist/mcp/)
bun run build:cli        # Standalone CLI (TypeScript → dist/cli/)
```

### Package for distribution

```bash
bun run dist            # Build for current platform
bun run dist:mac        # macOS (universal DMG)
bun run dist:win        # Windows (NSIS installer)
bun run dist:win:portable  # Windows (portable exe, no install)
bun run dist:linux      # Linux (AppImage + deb)
```

Output goes to `release/`. Uses [electron-builder](https://www.electron.build/) with configuration in the `"build"` field of `package.json`. These commands install it from `packaging/`, which has its own lockfile, so `bun install` does not include it.

## MCP Server

AppInspect includes a standalone [Model Context Protocol](https://modelcontextprotocol.io) server that exposes the full analysis engine to AI agents. No GUI or Electron needed — it runs as a plain process over stdio.

### Setup

```bash
bun install
bun run build:mcp
```

### Configure your MCP client

Add the server to your client's MCP configuration.

#### Claude Code

Add to `.mcp.json` in a project root (project-scoped) or `~/.claude.json` (global):
```json
{
  "mcpServers": {
    "appinspect": {
      "command": "bun",
      "args": ["/absolute/path/to/AppInspect/dist/mcp/server.js"]
    }
  }
}
```

**Claude Desktop** (`claude_desktop_config.json`), **Cursor**, **VS Code** — same `command` + `args` shape in their respective MCP settings.

#### OpenCode

Add to `~/.config/opencode/opencode.json` (or `opencode.json` in a project root):
```json
{
  "mcp": {
    "appinspect": {
      "type": "local",
      "command": ["bun", "/absolute/path/to/AppInspect/dist/mcp/server.js"],
      "enabled": true
    }
  }
}
```

Verify with `opencode mcp list` — the server should show as **connected**.

### Available tools

| Tool | Description |
|------|-------------|
| `analyse_file` | Analyse a file (IPA, Mach-O, DEB, .app, .xcframework, static library, dyld_shared_cache) or folder. Must be called before any other tool except `diff_files` and `list_cache_images`. A dyld_shared_cache needs `images`, the install paths or names of the libraries to open. Optional `arch` picks a fat-binary slice (`arm64`, `arm64e`, `x86_64`, `x86_64h`, `armv7`, ...). |
| `list_cache_images` | Install paths of the libraries in a dyld_shared_cache. Optional `filter`, `offset`, `limit` |
| `get_overview` | Analysis summary — header, hardening, build version, hooks, frameworks |
| `get_section` | Detailed data for a section (see below). Supports `filter`, `offset`, `limit` for large datasets, `namesOnly` and `names` for `objc` and `swift`, and `references` to list the functions that use each string. |
| `get_endpoints` | URLs in the active binary and the bundle's text files, sorted by host, with URL schemes and associated domains. Optional `filter`, `offset`, `limit` |
| `get_size_tree` | Bundle files as a size tree (what the Blocks treemap shows), with the active binary split into modules and an Electron `app.asar` split into its packed contents. Optional `maxDepth` (default 3). |
| `export_headers` | Write Objective-C headers for every binary into an `outputDir`, with a folder for each. Optional `binary` for just one |
| `read_file` | Read a file inside the analysed container, by its path or relative to the bundle (binary plists as XML; images and other binary content return metadata only). Optional `maxBytes` |
| `list_asar` | List files inside an Electron `app.asar` (flat, sorted by path). Optional `filter`, `offset`, `limit` |
| `read_asar_file` | Read a file from `app.asar` by archive-relative path (text up to `maxBytes`, 512 KB default and 32 MB max; images and other binary content return metadata only). Optional `maxBytes` |
| `extract_asar` | Extract every file from `app.asar` into an `outputDir`, preserving archive paths (packed, unpacked and linked entries). Returns written/skipped counts |
| `search` | Cross-binary search across all binaries in the loaded container. `section`: `objc` (class names and method selectors), `strings`, `symbols`, `libraries`, `swift` (Swift type full names). Optional `isRegex`, `caseSensitive`, `offset`, `limit` |
| `diff_files` | Compare two versions of an app or binary (`oldPath`, `newPath`). Returns the number of changes per section and binary, or the changes themselves with `section`. Optional `filter`, `change` (`added`, `removed`, `changed`, `renamed`, `unpaired`), `binary`, `offset`, `limit`, `arch`, and `images` for a dyld_shared_cache |
| `get_library_graph` | Dependency graph across all binaries (nodes + edges). Optional `category` (`system`, `framework`, `swift`, `embedded`) |
| `search_hex` | Find a byte pattern (hex, or `text:` prefix for a string) in a binary; returns file offsets. Optional `regionOffset`, `regionSize`, `caseInsensitive`, `binary` |
| `read_hex` | Read raw hex bytes from the binary. Supports offset, length, and hexdump or raw output format. |
| `switch_binary` | Change the active binary (framework/extension) so later calls default to it. Optional `arch` switches the architecture slice at the same time |

**`get_section` sections:** `strings`, `headers`, `libraries`, `symbols`, `objc`, `swift`, `entitlements`, `infoPlist`, `electron`, `security`, `files`, `hooks`, `size`

Every tool except `analyse_file`, `diff_files` and `list_cache_images` accepts an optional `path` parameter to target a specific analysis session. When omitted, it defaults to the last analysed file.

`get_overview`, `get_section`, `read_hex`, and `search_hex` also accept an optional `binary` index (from `overview.ipa.binaries`) to query any binary in the container directly, without `switch_binary` changing the active one.

Fat binaries default to the arm64 slice (or the first slice when arm64 is absent). Pass `arch` to `analyse_file` or `switch_binary` to choose a slice by name: `x86`, `armv6`, `armv7`, `armv7s`, `armv7k`, `x86_64`, `x86_64h`, `arm64`, `arm64v8`, `arm64e`, `arm64e.x1`, `arm64_32`. Requesting an architecture the binary does not contain is an error that lists the available slices.

### Example workflow

1. Agent calls `analyse_file` with a path to an IPA → gets an overview summary
2. Agent calls `get_section` with `section: "security"` → sees security findings
3. Agent calls `get_section` with `section: "strings", filter: "api.example.com"` → finds matching strings
4. Agent calls `search` with `query: "UIWebView", section: "objc"` → searches across all binaries

### Parallel analysis

Multiple files can be analysed concurrently (e.g. by subagents). Each `analyse_file` call creates an isolated session keyed by file path. Query tools target the correct session via the optional `path` parameter:

```
Subagent A: analyse_file({ path: "/tmp/App1.ipa" })
Subagent B: analyse_file({ path: "/tmp/App2.ipa" })
Subagent A: get_section({ section: "security", path: "/tmp/App1.ipa" })
Subagent B: get_section({ section: "symbols", path: "/tmp/App2.ipa" })
```

### Notes

- All analysis runs locally, offline, with no network requests
- The app does not need to be open — the MCP server is fully standalone
- The server reads whatever local path you ask it to analyse, running with your privileges. To confine `analyse_file`, `diff_files` and `list_cache_images` to a directory tree, start it with `APPINSPECT_ALLOW_ROOT=/path/to/root`.
- Large sections (strings, symbols, objc, swift, libraries) support pagination via `offset` and `limit` (default: 200 items) and text filtering via `filter`. Both apply to every list in the section, with the number of matches per list in `totals`
- `objc` and `swift` entries carry every member, so list them with `namesOnly: true` first, then fetch the ones you need with `names: ["ClassName"]` (exact match)
- Symbol entries include a `demangled` field with the readable name for Swift symbols; the original `name` is preserved as-is
- Extracted IPA/DEB content, libraries of a dyld_shared_cache and content-hash-verified inline Swift string scan results are cached in `~/.appinspect/cache/`
- Settings are shared with the desktop app (`~/.appinspect/appinspect-settings.json`), with sensible defaults if no settings file exists

## CLI

AppInspect also ships a standalone command-line entry point for headless and scripted use (CI, batch triage). It runs under Bun with no GUI or Electron, and emits the full analysis as JSON, the security findings as a [SARIF 2.1.0](https://sarifweb.azurewebsites.net/) report, a comparison of two versions as text or JSON, or Objective-C headers.

### Build

```bash
bun install
bun run build:cli        # or: bun run build (builds everything)
```

### Usage

```bash
bun run cli -- /path/App.ipa --sarif --out report.sarif --fail-on warning
bun run cli -- /path/App.ipa --json --section security
bun run cli -- /path/App.ipa --json --section security --section strings
bun run cli -- /path/App.ipa --json --no-pretty --out analysis.json
bun run cli -- /path/App.ipa --binary 1 --json        # analyse a specific binary
bun run cli -- /path/App.ipa --arch x86_64 --json     # analyse the x86_64 slice
bun run cli -- /path/App.ipa --binary 1 --arch arm64e --sarif  # both are composable
bun run cli -- diff /path/Old.ipa /path/New.ipa       # compare two versions
bun run cli -- headers /path/App.ipa --out headers    # export Objective-C headers
bun run cli -- /path/dyld_shared_cache_arm64e --image UIKitCore  # analyse a system library
```

`appinspect <file> [options]`

| Flag | Description |
|------|-------------|
| `--json` | Emit the full analysis as JSON (default) |
| `--sarif` | Emit a SARIF 2.1.0 report of the security findings |
| `--section <name>` | Restrict analysis and `--json` output to a section (repeatable), running only the parsers it needs; not accepted with `--sarif`: `overview`, `strings`, `headers`, `libraries`, `symbols`, `objc`, `swift`, `entitlements`, `infoPlist`, `electron`, `hooks`, `security`, `files`, `size` |
| `--binary <index>` | Analyse a specific binary index instead of the main one |
| `--image <name>` | Open this library of a dyld_shared_cache (repeatable), by install path or the end of one, such as its file name. Required for one |
| `--arch <name>` | Analyse a specific architecture slice of a fat binary: `x86`, `armv6`, `armv7`, `armv7s`, `armv7k`, `x86_64`, `x86_64h`, `arm64`, `arm64v8`, `arm64e`, `arm64e.x1`, `arm64_32` (default: arm64 when present, otherwise the first slice) |
| `--out <path>` | Write output to a file (overwrites an existing file; default: stdout) |
| `--no-clobber` | Refuse to write to an `--out` path that exists (exits 1) |
| `--pretty` / `--no-pretty` | Pretty-print or minify JSON (default: pretty) |
| `--fail-on <level>` | Exit 3 when a finding at/above this severity exists, whatever `--section` selects: `critical`, `warning`, `info`, or `none` (default: `none`) |
| `--quiet` | Suppress progress output on stderr |
| `--version` / `--help` | Print version / usage |

### Comparing two versions

`appinspect diff <old> <new> [options]`

Prints what was added, removed, changed and renamed between two files of any supported kind, with long lists cut short. `--json` emits everything instead. `--section`, `--image`, `--arch`, `--out`, `--no-clobber`, `--no-pretty` and `--quiet` work as above; `--sarif`, `--binary` and `--fail-on` do not apply. To analyse a file that is itself called `diff`, `headers` or `images`, write `./diff` for example.

- Main executables are compared with each other, and other binaries with the one at the same path, or the only one of that name. Each pair is compared on an architecture both have, arm64 if possible; it is an error when no pair has one
- Addresses, offsets and order are ignored. A changed UUID is shown but not counted. A binary whose bytes differ without a difference to list is pointed out, and so is a changed architecture of a universal binary other than the one compared
- Types whose names differ are paired when their members, conformances and use by other types single them out, and reported as likely renamed. Unless names were replaced throughout, as an obfuscator does, that takes members no other type has, so a new screen is not taken for an old one of the same shape. In obfuscated code, types that look too alike to pair are listed together as renamed but not paired, and only a difference in their number counts as added or removed
- Strings, Objective-C and Swift are skipped for a binary that is encrypted in either version
- The app's own Info.plist is compared key by key; those of frameworks and extensions are compared as files

### Exporting headers

`appinspect headers <file> --out <folder> [options]`

Writes a `.h` file for every Objective-C class, category and protocol of every binary in the file, with a folder for each binary, running only the parsers that takes. The objects of a static library share a folder. `--binary` picks a single binary, and `--image`, `--arch`, `--no-clobber` and `--quiet` work as above. What was written for each binary goes to stdout, with those skipped because they are encrypted or cannot be read; it exits 1 when that leaves nothing to write.

### Listing the libraries of a dyld_shared_cache

`appinspect images <dyld_shared_cache>`

Prints the install path of each, one per line, to pick those to pass as `--image`.

### Output & exit codes

The machine-readable payload goes to stdout (or `--out <path>`); progress goes to stderr and is suppressed by `--quiet`.

| Exit code | Meaning |
|-----------|---------|
| `0` | Success, or no findings at/above `--fail-on`. A diff exits 0 whether or not there are differences |
| `1` | Analysis failure |
| `2` | Usage error (unknown flags, missing file, a dyld_shared_cache without a usable `--image`) |
| `3` | A finding at/above `--fail-on` exists |

## Project structure

```
src/
  cli/               # Standalone CLI (JSON and SARIF output, version diff, header export)
  main/              # Electron main process
    analysis/        # Orchestrator, security scan engine, version diff
    deb/             # DEB archive extraction
    dyld-cache/      # dyld_shared_cache reading, and rebuilding of its libraries
    electron/        # Electron detection, ASAR parsing, fuse + archive scanning
    export/          # JSON, SARIF, ObjC header and diff text export
    ipc/             # IPC handlers
    ipa/             # IPA extraction
    static-library/  # Static library (.a) archive parsing
    xcframework/     # XCFramework slice discovery
    parser/          # Mach-O parsing (headers, load commands, strings,
                     #   symbols, ObjC + Swift metadata, code signatures, xrefs,
                     #   chained fixups, plists)
  mcp/               # Standalone MCP server (no Electron dependency)
  preload/           # Electron preload bridge
  renderer/          # UI
    components/      # Reusable UI components (tables, search, JSON tree, toast)
    shell/           # Everything around the tabs (open files, sections, binaries, settings)
    tabs/            # Tab renderers (one per analysis tab)
    utils/           # Shared helpers (DOM utilities, Mach-O decoders)
  shared/            # Types and IPC channel definitions
```

## Development

### Linting & Formatting

We use [Biome](https://biomejs.dev) for linting and formatting. Configuration is in `biome.json`.

```bash
bun run check       # Lint + format check
bun run check:fix   # Auto-fix issues
```

A pre-commit hook automatically runs `check:fix`, TypeScript type checking, and tests before each commit.

### Testing

```bash
bun test            # Run all tests
bun run typecheck   # TypeScript type check only
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for detailed development guidelines.

## Tech stack

- **Electron** — desktop shell
- **TypeScript** — full codebase, strict mode
- **Bun** — bundler and package manager
- **Biome** — linting and formatting
- **@modelcontextprotocol/sdk** — MCP server for AI agent integration
- [**wasm-swift-demangler**](https://github.com/iCrazeiOS/wasm-swift-demangler) — Swift symbol demangling (WebAssembly)
- **highlight.js** / **Prettier** — syntax highlighting and Beautify in file previews
