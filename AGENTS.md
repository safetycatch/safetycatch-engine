# AGENTS.md: rules for coding agents (and people) changing this repository

Short, binding rules. Details live in the linked files; read them before a larger change.

## Understand first

- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (analyzers, the verdict builder, nested calls and their limits). Rule format: [docs/RULES.md](docs/RULES.md). Threats in scope: [THREAT_MODEL.md](THREAT_MODEL.md).
- Four apps link this repository live (`link:../safetycatch-engine`): the browser extension, clipboard guard, AI-agent guard and scam checker. A change here changes them; run their checks before releasing a behaviour change, and never edit this folder while one of them is running tests.
- `src/` must stay free of Node and DOM APIs (checked by `tsconfig.lib.json`). No network access, telemetry or dynamic code.

## Commands (report the real counts)

```bash
pnpm install --frozen-lockfile
pnpm run typecheck
node --test --test-concurrency=2 "test/**/*.test.ts"   # or: pnpm test
node --run knip
pnpm run build
node scripts/check-docs.ts
```

- **Never run a bare `node --test`.** Without the glob Node also runs `test/golden/update.ts`, which rewrites `test/golden/verdicts.json`. Use `pnpm run golden:update` only for a deliberate behaviour change, and review the diff.
- After changing any rule pattern, run `pnpm run prefilters:update` before testing or measuring (a stale pre-filter silently disables a rule).
- Every rule needs a positive and a negative case in `test/rule-cases.ts`. A fix gets a test that fails without it.
- Timing checks belong in `pnpm run perf` on an idle machine, not in the tests.

## Benchmark protocol (accuracy claims)

1. Tune only on the dev split (`bench:public -- --split dev`, the PhreshPhish train split, the web-page dev half).
2. Run the full dev benchmark after the last rule edit.
3. Freeze: commit, then `node bench/freeze-hash.ts`.
4. Run the test and held-out splits **once**. Do not read their misses or tune on them.
5. Record before and after in [BENCHMARKS.md](BENCHMARKS.md) under `## <version> (<date>)` (CI checks the heading).

## Safety of the working machine

- No real attack payloads on disk or on command lines (antivirus quarantines them). Build samples from fragments (the `¦` marker plus `arm()` in `test/helpers.ts`) or Base64, and use reserved domains only (`example.com`, `*.example`, `*.test`, `*.invalid`).
- Never type invisible characters; use escapes.

## Every change

- Update [CHANGELOG.md](CHANGELOG.md) (Keep a Changelog), README sections the change affects (API table, Limitations), and the suite's SRS requirement (IDs `ENG-…`) and traceability row when a capability changes.
- New user-visible text goes into the message catalog in every locale (`src/i18n/locales/`); `test/i18n.test.ts` must stay green. Non-English text is machine translation until a native speaker reviews it: say so.
- When the minor version changes, update SECURITY.md "Supported versions" (CI checks it).
- Plain language, about a 12-year-old's reading level. Never call something "safe" when the check could not finish.

## Reporting

State what was run and what was not (real devices, other browsers). Never report a test, benchmark or behaviour that was not actually observed.
