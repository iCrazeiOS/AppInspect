# AppInspect

Desktop binary analysis tool for iOS/macOS apps. Built with Electron + TypeScript, vanilla DOM renderer (no framework). All analysis runs locally.

## Commands

```bash
bun install          # Install deps (also sets up Husky hooks via prepare)
bun run build        # Build all targets (main, preload, renderer, css, mcp, cli)
bun run start        # Build + launch Electron
bun run typecheck    # tsc --noEmit
bun test             # Run all tests (bun:test)
bun run check        # Lint + format check
bun run check:fix    # Lint + format with auto-fix
bun run dist         # Build + package with electron-builder
```

## Architecture

Three Electron processes with strict context isolation:

- **Main** (`src/main/`) — analysis orchestrator, file I/O, IPC handlers
- **Renderer** (`src/renderer/`) — vanilla TypeScript DOM manipulation, no framework
- **Preload** (`src/preload/`) — typed `window.api` bridge via contextBridge
- **MCP** (`src/mcp/`) — standalone MCP server for AI agents (runs under Bun, no Electron). **Important:** After running `bun run build:mcp`, you must restart Claude Code (or the MCP client) to pick up changes — the server process keeps running old code until restarted. If MCP tool results don't reflect your code changes, this is likely why.
- **CLI** (`src/cli/`) — headless entry point that emits JSON or SARIF, or a version diff as text or JSON (runs under Bun, no Electron)
- **Shared** (`src/shared/`) — types (`types.ts`, `ipc-types.ts`) and helpers shared across all processes

IPC: renderer invokes main via typed channels defined in `src/shared/ipc-types.ts`. Main sends progress/completion/error events back. Invoke channels are typed in `InvokeChannelMap`; event payloads are `ProgressPayload`, `AnalysisCompletePayload` and `AnalysisErrorPayload`.

Analysis data is split into **sections** (`overview`, `strings`, `headers`, `libraries`, `symbols`, `objc`, `swift`, `entitlements`, `infoPlist`, `electron`, `hooks`, `security`, `files`, `size`), named by `SectionName` in `ipc-types.ts`. Everything outside the renderer (IPC, session, JSON export, CLI `--section`, MCP `get_section`/`search`) calls them sections; "tab" is reserved for renderer UI, where each section is shown in a tab.

### Analysis pipeline

`AnalysisSession` (`src/main/analysis/session.ts`) drives one loaded container: extract → discover binaries → analyse the main binary → framework detection → bundle file scan → localisation → file tree. `binary-pipeline.ts` analyses each binary: Mach-O header → load commands → fixups → strings → symbols → ObjC metadata → Swift metadata → size breakdown → code signature → security scan → hook detection. `orchestrator.ts` only re-exports the API used by the IPC handlers, MCP server and CLI.

`diffSessions` (`diff-session.ts`) compares two analysed sessions: it pairs their binaries, reduces one pair at a time to snapshots without addresses, and compares those with the pure functions in `diff.ts`. `diff-renames.ts` matches types an obfuscator renamed and `diff-files.ts` compares bundle files. The result (`VersionDiff` in `src/shared/diff.ts`) is plain JSON. The GUI runs it through `Comparisons` (`comparisons.ts`), which analyses files that are not open in sessions of their own and drops results that are out of date.

The slower steps yield to the event loop (`setImmediate`) and report progress via callback.

### Parsers (`src/main/parser/`)

One module per format or metadata kind: `macho.ts`, `load-commands.ts`, `chained-fixups.ts`, `classic-fixups.ts`, `object-relocations.ts`, `symbols.ts`, `strings.ts`, `swift-small-strings.ts` (with `constant-tracker.ts` and its per-architecture decoders `arm64-constants.ts` and `x86-64-constants.ts`, and `arm64-tag-ranges.ts` which picks the functions worth following), `objc.ts`, `swift.ts`, `codesign.ts`, `plist.ts`, `xrefs.ts`, `ar.ts`, plus small helpers. They operate on `DataView` with explicit endianness and use `BigInt` for addresses/offsets.

### Caching

Extracted containers cached in `~/.appinspect/cache/` keyed by MD5(path+size+mtime). Cache mtime is touched on access for LRU-style pruning (7-day expiry). The Settings panel can clear the cache on demand; entries used by open sessions and fresh `-tmp-` dirs are kept.

## Code style

- **Files:** kebab-case (`load-commands.ts`, `data-table.ts`)
- **Types/interfaces:** PascalCase. Use `import type` for type-only imports
- **Functions:** camelCase. **Constants:** UPPER_SNAKE_CASE
- **Exports:** named exports, no default exports
- **Error handling:** parsers with a hard-failure mode (input is either valid and fully parseable or not — `macho.ts`, `plist.ts`, `codesign.ts`) return the shared `Result<T>` from `src/main/parser/result.ts` (`{ ok, data } | { ok, error }`) and never throw for malformed-but-expected input. Collection extractors (`strings`, `symbols`, `load-commands`, `objc`, `chained-fixups`, `xrefs`) return partial data best-effort, skipping malformed entries — an empty result is meaningful, not a failure. Use try-catch with informative messages at boundaries
- **BigInt:** used internally for addresses, converted to number/string before IPC serialisation (see `bigintReplacer` in `src/shared/json.ts`)
- **Counts and units:** use the shared helpers in `src/shared/format.ts` (`formatCount()`, `plural()`, `formatSize()`) instead of hardcoding plurals or units — e.g. `plural(n, "source map")`, not `` `${n} source map${n === 1 ? "" : "s"}` `` or a fixed `"Source Maps (1)"`. Supply an explicit plural when the default `+s` is wrong (`plural(n, "Dependency", "Dependencies")`). UI labels use sentence case
- **Linter:** Biome (see "Linting & Formatting" section)
- Keep implementations minimal. No unnecessary abstractions, helpers, or wrapper functions - unless it will sufficiently improve readability, or reduce code duplication
- Follow existing patterns in the file you're editing

## Linting & Formatting

Biome handles linting and formatting. Configuration in `biome.json`.

```bash
bun run lint        # Run linter only
bun run format      # Format files in place
bun run format:check # Check formatting (CI mode)
bun run check       # Lint + format check (unused symbols are errors, not warnings)
bun run check:fix   # Lint + format with auto-fix
```

**Style rules:**
- Indentation: Tabs
- Line width: 120 characters
- Semicolons: Always
- Quotes: Double quotes
- Trailing commas: None
- Arrow function parens: Always
- Bracket spacing: Yes

VS Code users: Install the recommended Biome extension for format-on-save.

## TypeScript config

Strict mode enabled. Key flags: `noUncheckedIndexedAccess`, `noFallthroughCasesInSwitch`, `noImplicitOverride`. Target ES2022. `skipLibCheck: true`.

## Testing

Framework: `bun:test` (`describe`, `it`, `expect`). Tests live in `__tests__/` directories next to the code they test.

`bunfig.toml` sets `[test] root = "src"`. Without it `bun test` walks the whole tree and also picks up any compiled `*.test.js` files in `dist/` (e.g. from running `tsc` without `--noEmit`) — stale copies that keep passing long after their TypeScript sources have changed.

- `src/main/parser/__tests__/` — parser unit tests (fixtures in `fixtures.ts`)
- `src/main/analysis/__tests__/` — security scan tests
- `src/main/ipa/__tests__/` — IPA extraction tests

When adding new features or modifying analysis logic, add or update corresponding tests. New scan/analysis features must also be exposed via the MCP server (`src/mcp/`) so AI agents can access them.

## README

When adding a significant user-facing feature (new tab, new MCP tool, major capability), update `README.md` to document it. Small additions that most users wouldn't care about should not be in the README just for the sake of it.

Treat the README as a description of the product at any point in time, not a changelog. Fold new items into the existing prose and lists at the same level of detail as comparable features — don't add "new", "now supports", "including the new X", dedicated examples, or extra explanation just because it is the change you made. A reader with no knowledge of release history should not be able to tell which part is newest.

## Pre-commit hook

Husky runs Biome auto-fix, re-stages changes, then runs `bun run check && bun run typecheck && bun test` before every commit. Auto-fixable issues are corrected automatically; unfixable lint errors will fail the commit. Do not bypass with `--no-verify`.

## Cross-platform

Must work on macOS, Windows, and Linux.

- macOS: traffic light buttons, `.app` bundle directory support in file picker
- Windows: title bar overlay, PowerShell for IPA extraction
- Linux: standard unzip

Use `process.platform` checks when platform-specific behaviour is needed. Never assume Unix-only APIs.

## Key dependencies

- `electron` — desktop framework
- `@modelcontextprotocol/sdk` — MCP server (AI agent integration)
- `bplist-parser` + `plist` — binary/XML plist parsing
- `fflate` — ZIP compression/decompression (dev dependency, used in tests)
- `electron-builder` — packaging
- `husky` — git hooks

## Build targets

Each process builds separately with Bun. Main and preload target Node (CJS, `--external electron`). Renderer targets browser. MCP targets Bun. CSS is concatenated into one file by `scripts/build-css.ts`.
