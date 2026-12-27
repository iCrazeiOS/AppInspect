# AppInspect

Desktop binary analysis tool for iOS/macOS apps. Built with Electron + TypeScript, vanilla DOM renderer (no framework). All analysis runs locally.

## Commands

```bash
bun install          # Install deps (also sets up the git hooks via prepare)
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
- **CLI** (`src/cli/`) — headless entry point that emits JSON or SARIF, a version diff as text or JSON, Objective-C headers, or the images of a dyld_shared_cache (runs under Bun, no Electron)
- **Shared** (`src/shared/`) — types (`types.ts`, `ipc-types.ts`) and helpers shared across all processes

IPC: renderer invokes main via typed channels defined in `src/shared/ipc-types.ts`. Sections and search results, which can be large, cross as JSON texts (`src/main/ipc/json-text.ts`) that the renderer parses itself (`joinJson`): objects are copied value by value on their way through the preload script, which takes several times as long. Main sends progress/completion/error events back. Invoke channels are typed in `InvokeChannelMap`; event payloads are `ProgressPayload`, `AnalysisCompletePayload` and `AnalysisErrorPayload`.

Analysis data is split into **sections** (`overview`, `strings`, `headers`, `libraries`, `symbols`, `objc`, `swift`, `entitlements`, `infoPlist`, `electron`, `hooks`, `security`, `files`, `size`), named by `SectionName` in `ipc-types.ts`. Everything outside the renderer (IPC, session, JSON export, CLI `--section`, MCP `get_section`/`search`) calls them sections; "tab" is reserved for renderer UI, where each section is shown in a tab. The Signing tab shows the `entitlements` section, and Strings also shows endpoints, which are not a section but come from `AnalysisSession.getEndpoints()`.

### Analysis pipeline

`AnalysisSession` (`src/main/analysis/session.ts`) drives one loaded container: extract → discover binaries → analyse the main binary → framework detection → bundle file scan → localisation → file tree. `binary-pipeline.ts` analyses each binary: Mach-O header → load commands → fixups → strings → symbols → ObjC metadata → Swift metadata → size breakdown → code signature → security scan → hook detection. `orchestrator.ts` only re-exports the API used by the IPC handlers, MCP server and CLI.

`diffSessions` (`diff-session.ts`) compares two analysed sessions: it pairs their binaries, reduces one pair at a time to snapshots without addresses, and compares those with the pure functions in `diff.ts`. `diff-renames.ts` matches types an obfuscator renamed and `diff-files.ts` compares bundle files. The result (`VersionDiff` in `src/shared/diff.ts`) is plain JSON. The GUI runs it through `Comparisons` (`comparisons.ts`), which analyses files that are not open in sessions of their own and drops results that are out of date.

Things only some callers need are worked out on demand and shared: which functions use each string (`string-references.ts`, built at most once per binary and also used by the security scan), endpoints (`endpoints.ts`, with URLs collected while bundle files are scanned for secrets), and the metadata for header export (`export/header-folders.ts`). Do not add another pass over the code or the bundle's files where an existing one can be shared.

The main process answers the window while it analyses, also when it prepares other images of a cache in the background, so nothing may keep it busy for more than a few milliseconds. Anything whose time grows with the size of a file is a generator that yields as it goes (`Steps` in `src/main/util/steps.ts`): the pipeline runs it with `runStepsInSlices`, and tests with `runSteps`. Analyses overlap this way, so keep no state for one in a module. Slower steps report progress via callback.

Closing a file stops what is worked out for it: `AnalysisSession.dispose` aborts the session's `signal`, which makes that throw. Pass it to `runStepsInSlices`, `runSystemTool` and `analyseBinaryFile`, and check it in a `catch` that goes on without what failed. The same file may be open again by then, so the IPC handlers send events with `sender`, and the renderer compares the tab itself after waiting, not its session id.

### dyld_shared_cache (`src/main/dyld-cache/`)

A cache holds thousands of libraries, called images here and in the CLI and MCP server. `AnalysisSession.setImages` says which to open. Without a usable choice `analyseFile` throws `ImageChoiceError`, to which the CLI and MCP server add how to make one; the GUI asks first (`shell/image-picker.ts`). `extractor.ts` finds images by name and writes each to the cache folder at its install path, so the rest of the pipeline sees ordinary Mach-O files.

- `cache-file.ts` reads the format by address: headers of every release, sub-caches, local symbols
- `slide-info.ts` decodes the packed pointers, whose format has five versions
- `image-index.ts` finds which image an address belongs to, and its symbol there
- `rebuild-image.ts` turns an image back into a file: plain pointers, bind opcodes for imports, and a segment with the names, selectors and protocols that images share in the cache

Do not teach the parsers about the cache where the rebuilt file can look like any other instead. `__tests__/cache-fixture.ts` writes small caches in the layouts of five releases; add one for a new layout, and check changes against real caches too.

### Parsers (`src/main/parser/`)

One module per format or metadata kind: `macho.ts`, `load-commands.ts`, `chained-fixups.ts`, `classic-fixups.ts`, `object-relocations.ts`, `symbols.ts`, `strings.ts`, `swift-small-strings.ts` (with `constant-tracker.ts` and its per-architecture decoders `arm64-constants.ts` and `x86-64-constants.ts`, and `arm64-tag-ranges.ts` which picks the functions worth following), `imported-calls.ts` (with `arm64-stubs.ts`), `objc.ts`, `swift.ts`, `codesign.ts` (with `cms.ts` for the signer), `plist.ts` (with a reader per format: `plist-xml.ts`, `plist-binary.ts` and `plist-openstep.ts`), `xrefs.ts`, `ar.ts`, plus small helpers. They operate on `DataView` with explicit endianness and use `BigInt` for addresses/offsets.

### Caching

Extracted containers cached in `~/.appinspect/cache/` keyed by MD5(path+size+mtime). Cache mtime is touched on access for LRU-style pruning (7-day expiry). The Settings panel can clear the cache on demand; entries used by open sessions and fresh `-tmp-` dirs are kept.

## Renderer UI

Every tab is built from the same components (`src/renderer/components/`, exported from its `index.ts`) and the same CSS building blocks (`src/renderer/index.css`). When adding or changing UI, look there first and reuse what exists.

### Components

| Need | Use |
|------|-----|
| Button, icon button, full-width button | `buildButton` (`variant`: `accent` for a tab's main action, `icon`, `block`) |
| Figures at the top of a tab | `buildStats` |
| Box with a title | `buildCard`, in a `.card-grid` when there are several |
| Label and value | `buildKV` (text values copy from their context menu), `buildRows` for several |
| Status, e.g. "Encrypted" / name, e.g. a class or flag | `buildBadge` / `buildTag`, `buildTagList` |
| Pass or fail | `buildCheck` |
| Switch between views or sort orders | `Segmented` |
| Filters that toggle | `FilterChips` |
| Pick one of many | `Dropdown` |
| Search | `SearchBar`, with `buildSearchToggle` for extra toggles |
| Searchable, sortable table | `SearchTable` (includes filters and searching all binaries; `onOpen` on a column makes it links), over a `DataTable`, which alone can have checkboxes or scroll sideways |
| Long list or tree | `VirtualList` |
| Searchable list of types | `TypeList`, with `CollapsibleList` for shorter lists under it |
| Resizable panels | `SplitView` |
| File tree with preview | `FileBrowser` |
| Plist or JSON value | `JsonTree` |
| Context menu | `showContextMenu`, with `copyItems` for the copy entries |
| Nothing to show in a tab / in a panel | `buildEmptyState` / `buildHint` |
| Waiting | `buildLoading` |
| Copying, notifications | `copyText`, `makeCopyable` (`utils/clipboard.ts`), `showToast` |
| Plain elements | `el` (`utils/dom.ts`) |

### Shell

`src/renderer/index.ts` only wires things together. What is around the tabs is in `src/renderer/shell/`, by job: `open-files.ts` (opening, switching and closing files), `section-tabs.ts` (switching and loading sections), `binary-selectors.ts`, `image-picker.ts`, `panels.ts`, `deferred-scan.ts`, `settings-panel.ts`, `export-menu.ts`, `keyboard.ts` and others. `__tests__/shell.test.ts` drives the real page in happy-dom; extend it when changing how files, binaries or sections are switched.

### Layout

- A tab's root is a `.tab-view`. Add `.tab-view--fill` when its content should fill the panel and scroll by itself (tables, lists, split views)
- Order from the top, leaving out what a tab does not need: stats, toolbar, search bar, filter chips, content
- In a `.toolbar`, views go on the left and actions on the right (`.spacer` on the first action)

### Styles

- Take colours, spacing and fonts from the variables in `index.css`. Padding, margins and gaps come from the `--space-*` scale, not pixel values
- Colour a status with a `Tone` (`toned()`, `.tone-*`) instead of a class per state. Green is good, yellow a warning, red bad; accent, orange and purple only tell things apart
- Names, values and code taken from a binary use the monospace font (`.mono`); labels use the UI font
- Shared styles go in `index.css`, or `css/lists.css` for lists, tables, search bars and split views. `css/shell.css` covers everything around the tabs. Add a class with a tab's prefix (e.g. `sz-`, `cmp-`) only for what is unique to that tab
- No inline `style` attributes in HTML: the CSP blocks them. Set `element.style` for values that are computed

### Changing it

- To make a tab look or behave differently, extend the shared component if other tabs would want it too. Do not copy it or override its styles from a tab
- Move something into `components/` once a second tab needs it, and add it to the table above
- Delete classes, options and exports that a change leaves unused

## Code style

- **Files:** kebab-case (`load-commands.ts`, `data-table.ts`)
- **Types/interfaces:** PascalCase. Use `import type` for type-only imports
- **Functions:** camelCase. **Constants:** UPPER_SNAKE_CASE
- **Exports:** named exports, no default exports
- **Error handling:** parsers with a hard-failure mode (input is either valid and fully parseable or not — `macho.ts`, `plist.ts`, `codesign.ts`) return the shared `Result<T>` from `src/main/parser/result.ts` (`{ ok, data } | { ok, error }`) and never throw for malformed-but-expected input. Collection extractors (`strings`, `symbols`, `load-commands`, `objc`, `chained-fixups`, `xrefs`) return partial data best-effort, skipping malformed entries — an empty result is meaningful, not a failure. Use try-catch at boundaries, and record what failed with the sections it leaves incomplete (`fail` in `binary-pipeline.ts`, `fail`/`attempt` in `session.ts`): it ends up in `AnalysisResult.errors`, which the affected tab, the exports, the CLI and the MCP server show. Never swallow a failure that makes a section look empty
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
- `src/main/dyld-cache/__tests__/` — dyld_shared_cache tests (synthetic caches in `cache-fixture.ts`)

When adding new features or modifying analysis logic, add or update corresponding tests. New scan/analysis features must also be exposed via the MCP server (`src/mcp/`) so AI agents can access them.

## README

When adding a significant user-facing feature (new tab, new MCP tool, major capability), update `README.md` to document it. Small additions that most users wouldn't care about should not be in the README just for the sake of it.

Treat the README as a description of the product at any point in time, not a changelog. Fold new items into the existing prose and lists at the same level of detail as comparable features — don't add "new", "now supports", "including the new X", dedicated examples, or extra explanation just because it is the change you made. A reader with no knowledge of release history should not be able to tell which part is newest.

## Pre-commit hook

`.githooks/pre-commit` runs Biome auto-fix, re-stages changes, then runs `bun run check && bun run typecheck && bun test` before every commit. Auto-fixable issues are corrected automatically; unfixable lint errors will fail the commit. Do not bypass with `--no-verify`.

## Cross-platform

Must work on macOS, Windows, and Linux.

- macOS: traffic light buttons, `.app` bundle directory support in file picker
- Windows: title bar overlay, PowerShell for IPA extraction
- Linux: standard unzip

Electron treats `.asar` files as folders and crashes on damaged ones, so wrap file access inside an opened bundle in `withoutAsar` (`src/main/util/no-asar.ts`). Tests run under Bun and do not catch this.

Use `process.platform` checks when platform-specific behaviour is needed. Never assume Unix-only APIs.

## Key dependencies

- `electron` — desktop framework
- `@modelcontextprotocol/sdk` — MCP server (AI agent integration)
- `fflate` — ZIP compression/decompression (dev dependency, used in tests)
- `electron-builder` — packaging. It has hundreds of dependencies, so it lives in `packaging/` with its own lockfile and only the `dist` scripts install it. Update it with `bun update --cwd packaging`

## Build targets

Each process builds separately with Bun. Main and preload target Node (CJS, `--external electron`). Renderer targets browser. MCP targets Bun. CSS is concatenated into one file by `scripts/build-css.ts`.
