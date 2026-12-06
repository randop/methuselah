# AGENTS.md

Methuselah: C++20 credential helper for Git, GPG, SSH, AWS CLI v2 and Docker
CLI. Meson build. Security-sensitive: it handles secrets and verifies the
processes that call it. Correctness and fail-closed behavior beat speed.

## Hard rules

1. **Build with `scripts/compile.sh`. Never guess compilation.** Do not run
   `meson setup`, `cmake`, `g++` or `ninja` directly for the main build, and
   do not invent flags, paths or env vars. The script already sets
   `PKG_CONFIG_PATH`, `BOOST_ROOT` and `CMAKE_PREFIX_PATH`, creates `.build`
   when missing (release, static), then runs `meson compile -C .build`.
2. Never print, log, commit or put secrets in argv, fixtures or error text.
3. Never weaken a security check (ownership, ptrace, pin, signature, trust
   policy) to make a build or test pass. Fail closed.
4. No new dependency, no scope creep, no drive-by refactors. Minimal diffs.
5. Do not run without being asked: `scripts/aws.sh` (sudo, creates system
   user, downloads), `scripts/deps.sh`, `scripts/deps-x11.sh` (download and
   build into `$HOME/opt`), `scripts/tests.sh` (reloads gpg-agent, opens the
   pinentry GUI), `scripts/debug.sh` (launches the GUI under gdb),
   `tests/security.sh` (only against a trusted executable).

## Build and test

Run from the repository root. Keep output small and keep the exit code:

```bash
./scripts/compile.sh > /tmp/compile.log 2>&1; rc=$?; tail -n 40 /tmp/compile.log; echo rc=$rc
```

| Goal | Command |
|---|---|
| Build (incremental) | `./scripts/compile.sh` |
| Clean rebuild, or deps changed | `./scripts/compile.sh --wipe` |
| Build tests | `meson compile -C .build methuselah-unit-tests methuselah-docker-unit-tests methuselah-decrypt-fd-test` |
| Run tests | `meson test -C .build` |
| Sanitizers | the exact `.build-san` commands in `BUILD.md` |
| Source code format | `./scripts/format.sh` |

- Plain `compile.sh` builds only the executable. Tests are `build_by_default: false`; build them with the command above.
- After any `meson.build` change, run `compile.sh` first so reconfigure sees
  the script's environment, then build tests.
- For `.build-san` setup, if dependencies are not found, export the same three
  variables exactly as defined at the top of `scripts/compile.sh`.
- `compile.sh` prints `missing!!!` when `$HOME/opt` x11 or Boost is absent.
  Report it and name the script (`deps-x11.sh` / `deps.sh`); do not improvise
  installs.
- Tests print `SKIP` for trust-policy checks when run as root or under `/tmp`.
  A skip is not a pass: report it. Run as a normal user in a build directory
  whose ancestors are not writable by others. `decrypt_fd` needs `gpg` and
  `gpgconf`.
- Build must stay warning-free under `-Wall -Wextra`.
- If the environment cannot build (missing deps, no display, no network), say
  so plainly and list what was not verified. Do not claim success.

## Repo map (look here first)

| Path | Contents |
|---|---|
| `include/methuselah/*.hpp` | Public API with doc comments. Read the header before the `.cpp`. |
| `src/main.cpp`, `application.cpp` | Entry; `--macro=<name>` dispatch (Gpg, Git, Dummy, Ssh, Aws, Docker). |
| `src/macro_*.cpp` | One entry per macro. |
| `src/*_cli_verifier.cpp`, `cli_verifier.cpp`, `*_signers.cpp` | Caller verification for AWS/Docker CLIs. Highest risk. |
| `src/security.cpp`, `memory_guard.cpp`, `secure_memory.hpp` | Hardening, anti-debug, secret memory. |
| `src/gpg_decrypt.cpp`, `pinentry_server.cpp`, `ui_session.cpp` | GPG decrypt, pinentry, raylib dialog. |
| `src/config.cpp` | Parses `~/.config/methuselah.conf` (old `pinentry.methuselah` is not read). |
| `tests/unit/` | `aws_test.cpp`, `docker_test.cpp`, `decrypt_fd_test.cpp`. |
| `docs/` | `aws.md`, `docker.md`, `ptrace.md` (user setup and threat model). |

## Meson wiring

- `core_sources` builds the static lib `methuselah-core` (no raylib, no GPG)
  that the executable and unit tests share. A new file that needs neither goes
  there; otherwise into `sources`.
- A new test needs its own `executable(..., build_by_default: false)` plus a
  `test()` entry, mirroring the existing ones.
- Version comes from `VERSION`. Do not bump it unless asked.

## Code conventions

- C++20 only. C++23 is probed solely for `std::format`; do not use it.
- Style is enforced by `.clang-format` (80 columns, 2 spaces). Format only
  files you changed: `clang-format -i <files>`. Do not run
  `scripts/format.sh`; it rewrites the whole tree and creates unrelated diffs.
- Use `#pragma once` in project headers and `namespace methuselah` for project
  declarations and definitions.
- Follow the include rules below in both `include/` and `src/`.
- Errors: return `boost::system::result<T, Failure>`. `Failure.reason` is a
  string literal and never contains secrets. Check the result before use.
- Secrets: use the existing secure-memory helpers and libsodium zeroing; do not
  copy secrets into `std::string` or logs.
- Comments explain why, in the existing style (full sentences, security
  rationale). Match the neighboring code before inventing patterns.
- Logging uses spdlog; release builds log at INFO, so never log secrets at any
  level.

### Include rules

For implementation files, use these groups in this order:

1. **Generated configuration header.** When the translation unit uses
   `config.h`, include it first and keep it by itself at the top of the file.
   It must be processed before project or system headers that may depend on
   configuration and feature-test macros.
2. **Project headers.** After one blank line, include project-owned headers
   with quotes, such as `"methuselah/security.hpp"`, and project-local
   generated headers such as `"hack_font.h"` and `"shader_sdf.h"`. Keep this
   as one contiguous block and sort paths lexicographically.
3. **External and system headers.** After one blank line, include angle-bracket
   headers in one contiguous block and sort them lexicographically by their
   written header path. Keep standard C++ headers, third-party headers
   (including Boost, spdlog, libsodium and raylib), and platform/POSIX headers
   (such as `fcntl.h`, `sys/types.h` and `unistd.h`) together in this same
   block. Do not split or regroup this block by library, language standard or
   operating system.
4. **RayGUI implementation exception.** In the one translation unit that
   provides the RayGUI implementation, keep the pair below together at the
   end of the include section, after the normal angle-bracket block:

   ```cpp
   #define RAYGUI_IMPLEMENTATION
   #include "raygui.h"
   ```

   The bundled `raygui.h` is included with quotes. Define
   `RAYGUI_IMPLEMENTATION` in exactly one translation unit in the program;
   do not put it in a shared header, repeat it in another source file, or add
   it globally through build flags. Other translation units that need RayGUI
   declarations may include `"raygui.h"` without defining the macro; place that
   include in the ordinary quoted project-header block and sort it with that
   block.

If a file does not need `config.h`, begin with its project-header block. If it
has no project headers, begin with the angle-bracket block. Use quotes for
headers owned or vendored in this project tree and angle brackets for
standard-library, external third-party and operating-system headers.

#### Raylib and RayGUI

- Include Raylib as `#include <raylib.h>` in the normal angle-bracket block.
  Keep it lexicographically sorted with the other external/system headers.
  A source file that directly uses Raylib declarations must include
  `raylib.h` directly; do not rely on `raygui.h` to include it transitively.
- In a translation unit that uses both libraries, make sure
  `<raylib.h>` appears before the special `RAYGUI_IMPLEMENTATION` /
  `"raygui.h"` pair. RayGUI depends on Raylib, and its documented integration
  order is Raylib first, then the implementation macro, then `raygui.h`.
- `RAYGUI_IMPLEMENTATION` belongs only in the implementation translation
  unit, currently `src/ui_session.cpp`. Keep the definition immediately
  before `#include "raygui.h"`; do not alphabetize, separate or move the pair
  into a different include block.
- Keep Raylib and RayGUI versions compatible. Do not upgrade either dependency
  or change their Meson wiring unless explicitly requested.

For a header file, keep `#pragma once` at the top. Include the headers that
directly provide the declarations used by that header; do not rely on another
header to include them transitively. Put quoted project dependencies before
the single, alphabetized angle-bracket block, with one blank line between the
groups. Public headers that expose POSIX types or declarations must include
the corresponding system header directly (for example, `<sys/types.h>` or
`<sys/stat.h>`). Do not add `config.h` to a public header merely to influence
include ordering; keep generated configuration dependencies in implementation
files unless the project explicitly requires otherwise.

Sort each block by the full include path as written. Do not separate or
regroup angle-bracket includes by library, language standard or operating
system. Avoid duplicate includes and remove an include only after confirming
that the file no longer uses declarations it provides. Ordering is subordinate
to correctness where an include establishes macros or other prerequisites:
keep `config.h` first and preserve required dependency order, especially the
Raylib-before-RayGUI requirement above, rather than applying a mechanical sort
that changes behavior.

## Tests

- New behavior and every security check gets a test in the matching file under
  `tests/unit/`, following the pattern already used there.
- Run the affected tests, not just the build.
- Fix the code, not the test, unless the test is wrong. Say why if you change
  an expectation.

## Docs and changelog

- User-visible change: add an entry to `CHANGELOG.md` (Keep a Changelog format;
  copy the top entry's shape) and update `README.md` / `docs/*.md` if setup,
  options or behavior changed.
- Do not claim platform support or verification the repo does not state.

## Token efficiency

- Do not read: `include/hack_font.h`, `include/shader_sdf.h`, `LICENSE`,
  `.git`, `.build*`, `subprojects/*/`, `resources/`.
- `CHANGELOG.md` is large: read only the first ~40 lines. `docs/aws.md` and
  `docs/docker.md` are long: `grep -n '^#'` then read the one section needed.
- Locate with `grep -rn '<symbol>' src include tests`, then view line ranges.
  Do not open whole files over ~200 lines (`cli_verifier.cpp`, `ui_session.cpp`,
  `aws_cli_verifier.cpp`, `security.cpp`).
- Do not re-read a file after your own edit. Batch related edits.
- Do not paste build logs or diffs back; summarize and quote only the failing
  lines.
- Read `BUILD.md` only when the build or test setup fails.

## Commits

Only commit when asked. Inspect `git status` and `git diff` first; one logical
change per commit, and recommend splitting unrelated changes.

- Conventional Commits 1.0.0: `<type>[scope][!]: <description>`.
- Types: feat, fix, docs, style, refactor, perf, test, build, ci, chore,
  revert. Use `fix` for security fixes.
- Description: imperative, lowercase, no final period. Scopes seen in history:
  `ui`, `config`, `aws`, `docker`.
- Add a body only when it helps (what and why, wrapped near 72 columns). Mark
  breaking changes with `!` and/or a `BREAKING CHANGE:` footer.
- Final line, after one blank line:
  `Assisted-by: <vendor> <model name> <version> <variant>`
  Use only details you actually know; omit unknown version or variant.

## Done means

1. `./scripts/compile.sh` exits 0 with no new warnings.
2. Affected tests built and run; skips and unbuilt targets reported.
3. Changed files formatted; docs and changelog updated if user-visible.
4. Final message: what changed, how it was verified, what was not verified.
