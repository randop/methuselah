# Include directives

Follow these conventions when adding, removing, or reordering `#include` directives in `include/` and `src/`. Keep include-only changes consistent with the surrounding project files.

## Include groups

For implementation files, use the following groups in this order:

1. **Generated configuration header.** When the translation unit uses `config.h`, include it first and keep it by itself at the top of the file. It must be processed before project or system headers that may depend on configuration and feature-test macros.
2. **Project headers.** After one blank line, include project-owned headers with quotes, such as `"methuselah/security.hpp"` and project-local generated headers such as `"hack_font.h"`. Keep this as one contiguous block and sort paths lexicographically.
3. **External and system headers.** After one blank line, include angle-bracket headers in one contiguous block and sort them lexicographically by their written header path.

Do not insert blank lines within either the project-header block or the angle-bracket block. In particular, keep standard C++ headers, third-party headers (for example Boost, spdlog, and libsodium), and platform/POSIX headers (for example `fcntl.h`, `sys/types.h`, and `unistd.h`) together in the same angle-bracket block. Do not create separate subgroups for those categories.

If a file does not need `config.h`, begin with its project-header block. If it has no project headers, begin with the angle-bracket block. Use quotes for headers owned by this project and angle brackets for standard-library, third-party, and operating-system headers.

## Header files

Keep `#pragma once` at the top of project headers. Include the headers that directly provide the declarations used by the header; do not rely on another header to include them transitively. Put quoted project dependencies before the single, alphabetized angle-bracket block, with one blank line between the groups.

Public headers that expose POSIX types or declarations should include the corresponding system header directly (for example, `<sys/types.h>` or `<sys/stat.h>`). Do not add `config.h` to a public header merely to influence include ordering; keep generated configuration dependencies in implementation files unless the project explicitly requires otherwise.

## Ordering and correctness

Sort each block by the full include path as written. Do not separate or regroup angle-bracket includes by library, language standard, or operating system. Avoid duplicate includes and remove an include only after confirming that the file no longer uses declarations it provides.

Ordering is subordinate to correctness where an include establishes macros or other prerequisites for later headers. Keep `config.h` first when present, and preserve any other demonstrably required order rather than applying a mechanical sort that changes behavior.

## Validation

After changing includes, build the affected target(s) and run the relevant tests using the repository's documented build workflow. Check public headers for self-containment when changing their dependencies. Do not invent or add new build commands to this guide until they have been verified against the project configuration.
