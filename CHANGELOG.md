# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.10] - 2026-12-07

### Added
- `methuselah doctor` checks the environment, configuration, credential-file
  permissions, GnuPG setup, graphical display, trusted CLI installations,
  pins, signer policies, and the Yama ptrace restriction. It is read-only,
  and exits non-zero when it finds an error. On an interactive terminal,
  automatic color is disabled by non-empty `NO_COLOR` or by `TERM=dumb`
  (even when `NO_COLOR` is unset). Empty `NO_COLOR` does not disable color.

- Doctor checks the optional `methuselah-gpg-wrapper` and
  `methuselah-ssh-wrapper` scripts in `PATH`: executability, ownership,
  group or other write access, and whether `methuselah` resolves to the
  running helper.

### Changed
- An invalid `fps`, `project_tag`, or `theme` value in `[ui]` is still
  rejected, but the message now lists the accepted values instead of repeating
  the rejected one.

### Fixed
- Doctor checks pins against the CLI candidates it reported, rejects relative
  Docker helper PATH matches, escapes diagnostic control characters, and
  reports X11 configuration without claiming connectivity.
- Doctor inspects and parses configuration through one file descriptor.
  Top-level INI keys are ignored, and host sections without `gpgfile` are
  reported. Git paths and permission advice now match Git helper behavior.
- Host sections with no keys no longer hide a later matching section that
  names a GPG file. Doctor still reports the empty section.

## [0.9.9] - 2026-12-02

### Added
- `theme=auto` follows the Linux desktop's light or dark preference. The
  detector reads GTK, GNOME/Cinnamon/MATE, KDE, and XFCE settings, and falls
  back to the light dialog when no preference is found.

### Changed
- The `theme` option now defaults to `auto`, so the dialog matches the
  desktop unless `theme=light` or `theme=dark` overrides it.

### Fixed
- Automatic theme detection respects KDE's system configuration defaults and
  applies the user's overrides first.
- A desktop settings helper that closes stdout before exiting can no longer
  stall the dialog.

## [0.9.8] - 2026-12-02

### Added
- `theme` option in the `[ui]` section of `~/.config/methuselah.conf` selects
  the dialog color scheme. `theme=light` keeps the existing light dialog;
  `theme=dark` uses a dark palette with light text, raised controls, and an
  orange focus color. The value is case-insensitive and defaults to `light`.
  An unknown value is rejected like any other parse error.

### Changed
- The passphrase dialog is 10% larger, with its input field, reveal button,
  message area, and action buttons scaled to match.

## [0.9.7] - 2026-12-02

### Changed
- The GPG passphrase dialog shows the description, error, and prompt supplied
  by `gpg-agent`, with the same wrapping and scrolling as the SSH passphrase
  prompt, so long key descriptions stay readable.

### Fixed
- The GPG passphrase dialog displays `%00` literally in titles and messages
  so text after the escape stays visible.

## [0.9.6] - 2026-12-02

### Changed
- The passphrase dialog wraps long prompts and gives them a scrolling text
  box, so long SSH agent prompts stay readable instead of overflowing the
  dialog.

## [0.9.5] - 2026-12-02

### Changed
- The SSH passphrase dialog shows the prompt OpenSSH supplies, such as
  `Enter passphrase for key '/home/user/.ssh/id_rsa':`, so the key being
  unlocked is visible. A missing or empty prompt keeps the generic message.

## [0.9.4] - 2026-12-02

### Fixed
- The SSH host-key confirmation dialog shows the host and fingerprint from
  OpenSSH's prompt, with wrapping and scrolling for longer prompts.

### Added
- `UiSession::confirm()` and an SSH host-key verification dialog with
  **Reject** and **Trust host** actions. The dialog advises users to verify
  the host and its SHA256 fingerprint from SSH's output using a trusted
  source.

### Security
- SSH askpass no longer automatically accepts unknown host keys. Only the
  explicit **Trust host** action sends `yes` to SSH; rejecting, closing the
  dialog, or failing to initialize the UI does not accept the host.

### Changed
- The SSH askpass wrapper forwards OpenSSH's prompt arguments unchanged.
  The SSH macro distinguishes host-key confirmation prompts from passphrase
  prompts and opens the corresponding in-app dialog.

## [0.9.3] - 2026-12-02

### Added
- `[ui]` section in `~/.config/methuselah.conf` with two options for the
  passphrase dialog, both defaulting to `false`:
  - `fps=true` shows the frame rate counter.
  - `project_tag=true` shows the name and version banner.

  Values are `true`/`false`, `yes`/`no`, `on`/`off`, or `1`/`0`, in any case.
  Key names are case-sensitive. A value that is none of these is rejected when
  the file is read, like any other parse error.
- `UiSettings` and `Config::ui()`. The `[ui]` section is parsed with the rest
  of the configuration and is never treated as a host, so it cannot map to a
  GPG file.
- `load_ui_settings()` for the flows that do not otherwise read the
  configuration (SSH, dummy, credential flow, pinentry). A missing or
  unreadable file, or a bad value, falls back to the defaults, so the
  passphrase dialog always opens.

### Changed
- The passphrase dialog no longer shows the frame rate counter or the project
  tag banner by default. Add `fps=true` and `project_tag=true` under `[ui]` to
  bring them back.
- `UiSession` takes the settings as a constructor argument; with none given,
  both decorations stay off.

## [0.9.2] - 2026-12-02

### Changed
- The configuration loader reads `~/.config/methuselah.conf`. Git, AWS CLI,
  and Docker credential sections move with that file;
  `~/.config/pinentry.methuselah` is no longer read.

## [0.9.1] - 2026-12-02

### Changed
- The passphrase dialog opens with the input focused. The field starts in
  edit mode, which is the only state in which `GuiTextBox` accepts
  keystrokes, and `SetWindowFocused()` pulls the undecorated window forward
  so those keystrokes are not lost behind the caller.

## [0.9.0] - 2026-11-26

### Added
- `--macro=docker`: a read-only Docker credential helper, also selected when
  the program is invoked as `docker-credential-methuselah`. It answers `get`
  and `list`; `store` and `erase` are refused. Credentials stay in the
  GPG-encrypted file mapped by the `[docker:<server>]` section of
  `~/.config/pinentry.methuselah` and are written as the JSON document the
  helper protocol expects. Registry names are matched exactly, without the
  scheme or a trailing slash, by host, and through Docker Hub's
  `docker.io`/`index.docker.io`/`registry-1.docker.io` spellings. Setup and
  verification are documented in `docs/docker.md`.
- `DockerCliVerifier`: refuses to hand over credentials unless the caller:
  - is the native `docker` executable at `/opt/methuselah/docker/docker`,
    `/usr/local/bin/docker`, or `/usr/bin/docker`, matched by the inode of
    `/proc/<pid>/exe`, so a copied, renamed, swapped, or deleted binary
    fails. Every path component and the executable are owned by root or the
    `methuselah` service account, never the calling user, and are not
    writable by group or others. The caller must also share the helper's root
    and mount namespace;
  - matches a SHA-256 digest when the root-owned
    `/etc/methuselah/docker-cli.sha256` pin file exists. The file is a
    `sha256sum`-style list with `#` comments and blank lines; a file that is
    present but not root-owned, unreadable, malformed, empty, or larger than
    64 KiB fails closed;
  - reports no attached tracer (a snapshot) and runs under a Yama
    `ptrace_scope` of at least 2; the root-owned
    `/etc/methuselah/allow-weak-ptrace` waives this;
  - was not started with a global option before the subcommand that redirects
    the daemon, swaps the config, or weakens TLS: `--config`, `--context`,
    `--host`, `-c`, `-H`, `--tls*`, `--debug`, or `-D`. Options after the
    subcommand are not global and are not checked;
  - was not started with loader, interpreter, resolver, or trust-store
    overrides: `LD_*`, `MALLOC_*`, `GCONV_PATH`, `LOCPATH`, `NLSPATH`,
    `HOSTALIASES`, `GODEBUG`, `SSL_CERT_FILE`, `SSL_CERT_DIR`,
    `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `OPENSSL_*`, or
    `SSLKEYLOGFILE`. `DOCKER_*` is deny-by-default: only `DOCKER_API_VERSION`,
    `DOCKER_BUILDKIT`, `DOCKER_CLI_EXPERIMENTAL`, `DOCKER_CLI_HINTS`,
    `DOCKER_CONTENT_TRUST`, `DOCKER_DEFAULT_PLATFORM`,
    `DOCKER_HIDE_LEGACY_COMMANDS`, `DOCKER_SCAN_SUGGEST`, and
    `DOCKER_STACK_ORCHESTRATOR` pass. `DOCKER_CONFIG`, `DOCKER_HOST`,
    `DOCKER_CONTEXT`, `DOCKER_TLS`, `DOCKER_TLS_VERIFY`, `DOCKER_CERT_PATH`,
    `DOCKER_AUTH_CONFIG`, `DOCKER_CUSTOM_HEADERS`, and
    `DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND` are refused;
  - has a root-controlled, non-empty `HOME` set once; `.docker` and
    `.docker/config.json` under it are root-controlled too;
  - maps only executable files owned by root or the `methuselah` account
    through trusted paths, apart from libffi's `/memfd:libffi` trampoline.
    Deleted mappings other than that trampoline are refused. No mapping may
    be a writable and executable file mapping or anonymous and executable
    (the latter can be accepted with a root-owned
    `/etc/methuselah/allow-anonymous-exec`);
  - writes only to a pipe whose read end the verified caller holds.
- `DockerCredentials`: parses `username`/`password` lines (with `user`,
  `login`, `email`, `secret`, `token`, `identitytoken`, and `identity`
  aliases, an optional `docker` prefix, and case-insensitive names), rejects
  unknown and duplicate keys, validates lengths and control characters, keeps
  the values in guarded `SecureString`s, and escapes them into the helper's
  JSON. Errors never include the values.
- `DockerSigners` and the optional root-owned
  `/etc/methuselah/docker-signers`: when a server is listed, its credential
  file must carry a good signature from that OpenPGP key and every signature
  on the file must verify. Servers use the same aliases as the configuration
  sections; an absent file or an unlisted server enforces nothing. A policy
  file that is not root-owned, malformed, too large, or lists overlapping
  spellings fails closed.
- Unit tests (`meson test -C .build`) for Docker credential parsing, JSON
  escaping, server aliases, signer policy, argument and environment checks,
  pin and hash handling, memory maps, ptrace parsing, output-channel checks,
  `SecurityVerdict`, and `verify_docker()` against real `/proc` state.
- `Security::verify_docker()` exposes the Docker caller check and returns a
  `SecurityVerdict`, mirroring `verify_aws()`.
- `docs/docker.md` with install, encryption, registry mapping, root-controlled
  Docker home, pinning, ptrace, signing, and verification guidance; the README
  lists Docker support and links to it.

### Changed
- `InstanceLock::Mode::wait` is used for the Docker macro, so concurrent
  helper requests wait for the passphrase prompt instead of returning an
  empty success.
- The Docker macro selects its action from the first argument that is not
  `--macro=docker` or `--`, so both `methuselah --macro=docker get` and
  `docker-credential-methuselah get` work.
- `CliVerifier` (`cli_verifier.{hpp,cpp}`) is the shared base of
  `AwsCliVerifier` and `DockerCliVerifier`. It runs the one verification
  sequence (ptrace policy, tracer, caller executable, installation match, pin,
  arguments, launch context, memory maps, same-process re-check) in the order
  it always had. Each CLI supplies a `CliProfile` of `constexpr`
  `SecurityVerdict` tables, so every message is unchanged and
  `SecurityVerdict` still only accepts string literals, plus small hooks for
  its forbidden arguments and environment and its home or config check.
  Public statics such as `parse_pin_file` and `unsafe_mapping` keep their
  names on both classes.
- `CliSigner` (`cli_signer.{hpp,cpp}`) is the shared base of `AwsSigners` and
  `DockerSigners`: policy-file loading, line parsing and fingerprint
  validation. The AWS profile-name rules and the Docker server aliases stay in
  the derived classes.
- `TrustedFileVerdicts` replaces the repeated `TrustedFileContent::Status`
  switches with one helper.
- `release_credentials(...)` is the one flow behind `--macro=aws` and
  `--macro=docker`; each macro supplies a parser and a renderer. Each macro
  still runs its own pre-steps in the same order, so which error is reported
  first is unchanged.
- `application.cpp` is split into one file per macro, and `parse_macro` is
  table-driven.
- The core is a `methuselah-core` static library, so the source list is no
  longer repeated for the executable and each unit test.
- Boost.Scope: `UniqueFd` is `boost::scope::unique_fd`, the gpgme wrappers are
  `boost::scope::unique_resource`, and secrets are wiped by `scope_exit`, so
  a wipe now also runs on early returns and exceptions, not only on the path
  that reached the trailing `secure_clear`.
- Boost.System: `AwsCredentials::parse` and `DockerCredentials::parse` return
  `Result<Credentials>`, the file readers return `result<std::string,
  ReadError>`, and a signer `Lookup` is `Result<std::string>`. A failed parse
  no longer carries an empty credentials object.
- Boost.Container: `flat_set` and `small_vector` replace a `std::set` and a
  short `std::vector`.
- `config.cpp` keeps Boost.PropertyTree, and a repeated section or key still
  throws. Section names now match with `strutil::ascii_iequals`.

### Security
- Output is bound to the verified caller: stdout must be a pipe whose read
  end the Docker CLI holds, checked before the prompt and again before
  writing. Sockets and pipes read by anyone else are refused.
- The Docker macro re-verifies the caller after the passphrase prompt, right
  before writing credentials. It checks that the parent is still the verified
  caller, aborts if a signal arrived, and refuses a stdout that is not a pipe
  the caller reads.
- The encrypted credentials file must be a regular file owned by the user and
  not writable by group or others; a symlink in its final path component is
  refused.
- The root-controlled `HOME`, `.docker`, and `.docker/config.json` requirement
  prevents a user-writable Docker config from changing `credHelpers`,
  `currentContext`, or CLI plugins behind the helper's back.
- Credentials are parsed into guarded `SecureString`s, and the JSON document
  is assembled and written with the secure memory helpers rather than
  `std::cout`.
- A failed, cancelled, or contended Docker request exits non-zero with no
  output; it never reports an empty success.
- `trusted_path` keeps the components still to resolve in a deque instead of
  rebuilding the remaining path for every component. What it accepts and
  returns is unchanged (checked against the previous implementation over about
  556k generated paths, with a fixture of relative, absolute, chained and
  looping symlinks). Each component is still checked with an `lstat` of the
  full path, so this removes the user-space cost, not the kernel's re-walk of
  the path; at the deepest path `PATH_MAX` allows, a call went from about
  181 ms to about 105 ms.
- The unit tests and the decrypt integration test pass under
  AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer. See
  `BUILD.md`.

### Fixed
- `resolve_path` expanded `$HOME` as a bare substring, so `$HOMEDIR` and
  `$HOME_X` were mangled. It now expands it only at a variable-name boundary.
- `ProcessInfo::argv()` read at most 1 MiB, while `cmdline()` allows 4 MiB and
  the comment said they were the same read. A caller with legitimately large
  arguments (up to `ARG_MAX`, typically 2 MiB) failed verification. Both now
  use 4 MiB.
- The AWS verifier skipped a `/proc/<pid>/maps` line that ends right after the
  inode, hiding an anonymous executable mapping; the Docker verifier already
  accepted it. Both now do. Kernels pad these lines, so real maps are
  unaffected.
- A gpgme constructor that reports success but returns no object is now an
  error instead of a null handle.

### Build
- Boost 1.92.0 is required
- `-std=c++23` is still only the `std::format` probe; the language baseline is
  C++20.

## [0.8.0] - 2026-11-24

### Added
- `--macro=aws`: an AWS CLI `credential_process` helper. Credentials stay in
  the GPG-encrypted file mapped by the `[aws:<profile>]` section of
  `~/.config/pinentry.methuselah` and are released only to a verified AWS CLI
  v2 as the JSON document the CLI expects, written straight to the pipe it
  reads. The optional argument selects the profile (`default` when omitted);
  profile names are 1 to 64 characters from letters, digits, `_`, `-`, `.`,
  and `@`. Setup and verification are documented in `docs/aws.md`.
- `AwsCliVerifier`: refuses to hand over credentials unless the caller:
  - is the native `aws` executable of a supported AWS CLI v2 installation,
    matched by the inode of `/proc/<pid>/exe`, so a copied, renamed, swapped,
    or deleted binary fails. Every path component and the executable are owned
    by root or the `methuselah` service account, never the calling user, and
    are not writable by group or others. The caller must also share the
    helper's root and mount namespace;
  - matches a SHA-256 digest when the root-owned
    `/etc/methuselah/aws-cli.sha256` pin file exists. The file is a
    `sha256sum`-style list with `#` comments and blank lines; a file that is
    present but not root-owned, unreadable, malformed, empty, or larger than
    64 KiB fails closed;
  - reports no attached tracer (a snapshot) and runs under a Yama
    `ptrace_scope` of at least 2, which is what stops a same-user parent from
    attaching later; a root-owned `/etc/methuselah/allow-weak-ptrace` waives
    this;
  - was not started with `--endpoint-url`, `--ca-bundle`, `--no-verify-ssl`,
    `--debug`, `--cli-auto-prompt`, or `configure export-credentials`,
    including unambiguous option prefixes; `--cli-auto-prompt` is refused even
    after `--`;
  - was not started with loader, interpreter, endpoint, model, trust-store, or
    token-file overrides: `LD_*`, `PYTHON*`, `MALLOC_*`, `GCONV_PATH`,
    `LOCPATH`, `NLSPATH`, `HOSTALIASES`, `AWS_ENDPOINT_URL*`, `AWS_DATA_PATH`,
    `AWS_CA_BUNDLE`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`,
    `AWS_CONTAINER_CREDENTIALS_FULL_URI`,
    `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`, `AWS_WEB_IDENTITY_TOKEN_FILE`,
    `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `SSL_CERT_DIR`,
    or `SSLKEYLOGFILE`. `AWS_CLI_AUTO_PROMPT` must be unset or `off`. The
    official bundle may set `LD_LIBRARY_PATH` to exactly its own executable
    directory once; `LD_LIBRARY_PATH_ORIG` and any other value are refused;
  - has a root-controlled, non-empty `HOME` set once; the `.aws` directory and
    any `.aws/config` or `.aws/credentials` file are root-controlled too.
    `config` has no `[plugins]` section, and neither file enables auto-prompt
    (`cli_auto_prompt` must be unset or `off` in every profile);
  - maps only executable files owned by root or the `methuselah` account
    through trusted paths, apart from libffi's `/memfd:libffi` trampoline.
    Deleted mappings other than that trampoline are refused.
- `scripts/aws.sh` installs the official AWS CLI v2 for an unprivileged
  `methuselah` system user on Linux x86_64 or aarch64. The bundle lives under
  `/opt/methuselah/aws-cli`, owned by `methuselah:users` with read and execute
  access for `users`; `/opt/methuselah`, the `/usr/local/bin/aws` and
  `aws_completer` symlinks, and the refreshed SHA-256 pin are root-owned. The
  script refuses to run as root or as `methuselah`, creates the service user
  and `users` group when needed, adds the invoking account to `users`, and can
  be rerun to update the CLI and refresh the pin.
- `Security::trusted_file()`, `Security::trusted_directory()`, and
  `TrustPolicy` extend the `trusted_executable()` path and ownership checks to
  regular files and directories and to an explicit owner list.
  `ProcessInfo::readProc()` and `ProcessInfo::argv()`,
  `GpgDecryptor::decrypt_fd()`, and `resolve_path(..., canonicalize)` support
  the AWS flow.
- `InstanceLock::Mode::wait`: concurrent `credential_process` calls wait on a
  separate lock file instead of exiting, in no guaranteed order and for at most
  three minutes; `SIGINT`/`SIGTERM` cancel the wait.
- `AwsSigners` and `GpgDecryptor::decrypt_fd(..., required_signer)`: when the
  root-owned `/etc/methuselah/aws-signers` lists a profile, its credential
  file must be signed (and encrypted) by exactly that OpenPGP key. Other
  profiles, and an absent policy file, enforce nothing; a policy file that is
  not root-owned or is malformed fails closed.
- Unit tests (`meson test -C .build`) for credential parsing, argument,
  environment, CLI-config, memory-map, pin, and hash checks, the trust policy,
  service-account installs, `SecurityVerdict`, and `verify()` against real
  `/proc` state from child processes. The test target is built on demand and
  needs neither raylib nor GPG.
- `docs/aws.md` with install, encryption, profile, CLI-home, pinning, and
  verification guidance; the README lists AWS CLI support and links to it.

### Changed
- `AwsCliVerifier` accepts root-owned AWS CLI v2 installations and
  installations owned by the unprivileged `methuselah` service account,
  including `/opt/methuselah/aws-cli`. Path components may belong to root or
  `methuselah`, but never to the calling user, and must not be writable by
  group or others.
- `Security::verify_git()`, `verify_gpg()`, `verify_ssh()`, and `verify_aws()`
  return a `SecurityVerdict` (`std::errc` result plus a reason). Success uses
  `std::errc{}`, policy refusals use `std::errc::permission_denied`, and
  verification faults use `std::errc::io_error`. The verdict can be unpacked
  with `const auto [result, reason] = ...`. `reason` is a `std::string_view`
  that only accepts string literals, so it cannot dangle; variable detail
  (an argument, variable, or path) moved to trace logging. `AwsVerdict` and the
  `verify_aws(std::string *)` out-parameter are gone, and
  `AwsCredentials::parse()` returns an `AwsParseResult` in the same shape.
- The AWS macro decrypts from the already-open, verified credential file
  descriptor and rewinds it for retries, rather than reopening the path. The
  final path component may not be a symlink.
- The unknown-macro check now runs before the instance lock is taken.
- Internal clean-up of the AWS helper, with no change to what it accepts or
  refuses. `AwsCliVerifier::verify()` is split into one function per check
  (tracer, executable identity, pin, arguments, launch context, memory maps);
  `AwsCredentials::parse()` is table-driven; one `read_all()`/`read_chunks()`
  loop, `UniqueFd`, and `strutil` helpers (`include/methuselah/fd_io.hpp`,
  `text_util.hpp`) replace the per-file copies; `Security::read_trusted_file()`
  is the single "read a root-owned policy file" routine behind the pin file and
  the signer policy; `DecryptResult::not_signed()` replaces matching the error
  text; the redundant `verdict()` wrapper and the hand-written `starts_with`
  are gone. The instance lock's wait loop is its own function and uses
  `steady_clock`.
- `ProcessInfo::cmdline()` now reads through the same bounded reader as
  `argv()` (4 MiB limit) instead of an unbounded stream.

### Security
- The AWS CLI pin file is now read with the same checks as the signer policy:
  opened with `O_NOFOLLOW`, and the opened descriptor must itself be a regular
  file owned by root without group or other write access. Previously only the
  path was vetted before the open.
- Output is bound to the verified caller: stdout must be a pipe whose read end
  the AWS CLI holds, checked before the prompt and again before writing.
  Sockets and pipes read by anyone else are refused.
- The environment check is deny-by-default for `AWS_*` (only inert settings
  such as `AWS_PROFILE` and `AWS_REGION` pass) and also refuses `OPENSSL_*`,
  which can load code or swap the trust store after the one-time memory-map
  check.
- Memory maps are rejected when a file mapping is writable and executable,
  or any region is anonymous and executable (the latter can be accepted with a
  root-owned `/etc/methuselah/allow-anonymous-exec`, because some libffi
  builds use anonymous executable memory for closures).
- Credentials that expire within 15 minutes are refused, because the CLI would
  otherwise re-run the helper, and its passphrase prompt, on every request.
- The passphrase prompt closes after two minutes and the `credential_process`
  lock wait gives up after three, so an abandoned dialog cannot block every
  later request for ever.
- `scripts/aws.sh` verifies the AWS CLI installer's signature against the
  published signing key and downloads, verifies, unpacks, and runs it inside a
  private directory owned by the service account, so another process of the
  invoking user cannot swap files between verification and installation (the
  SHA-256 pin is taken from what was installed).
- The AWS macro re-verifies the caller after the passphrase prompt, right
  before writing credentials. It checks that the parent is still the verified
  caller, aborts if a signal arrived, and refuses a stdout that is not a pipe
  the caller reads.
- The encrypted credentials file must be a regular file owned by the user and
  not writable by group or others; a symlink in its final path component is
  refused.
- Credentials accept both the short names and the `~/.aws/credentials`
  spellings. Unknown and duplicate keys are rejected. Access keys, secret
  keys, and session tokens are length- and character-checked; `session_token`
  requires an `expiration` in `YYYY-MM-DDTHH:MM:SSZ` UTC form that is still in
  the future. Errors never include secret values.
- Credentials are parsed into guarded `SecureString`s, and the JSON document
  is assembled and written with the secure memory helpers rather than
  `std::cout`.
- A failed, cancelled, or contended AWS request exits non-zero with no output;
  it never reports an empty success.

## [0.7.1] - 2026-11-23

### Security
- Fixed CVE-2026-129975, a double free in GPGME's `read_status()` and
  `read_colon_line()` reachable through a crafted OpenPGP key with a very long
  user ID. Both functions grew their 1024-byte buffer but only wrote the new
  pointer back to the engine context on exit, so early returns left a stale
  pointer that was later freed a second time. The flaw dates back to 2002 and
  could allow data exfiltration and possibly remote code execution.

### Changed
- Raised the minimum GPGME version from 2.2.0 to 2.3.1 in `meson.build`, and
  `scripts/deps.sh` now builds gpgme 2.3.1.
- `scripts/deps.sh` rebuilds gpgme when its pkg-config metadata is missing or
  older than the pinned version, so an existing 2.2.0 build is replaced.

## [0.7.0] - 2026-11-21

### Added
- `tests/security.sh`, a Linux-only script that launches the helper and checks
  its process hardening, with an optional check that startup is refused under
  `strace`.
- `scripts/deps-x11.sh` builds the X11 libraries and OpenGL dispatch under
  `$HOME/opt/x11`.
- `scripts/tests.sh`, an end-to-end test that reloads the GPG agent and runs a
  `gpg --clearsign` passphrase prompt through the pinentry.
- Local `fmt` 12.0.0 wrap in `subprojects/` so spdlog's `fmt` dependency does
  not rely on WrapDB.

### Changed
- libsodium 1.0.22 or newer, built as a static library, is now a required
  dependency. `scripts/deps.sh` builds it when the distribution does not supply
  it, and `BUILD.md` documents the requirement.
- `scripts/compile.sh` and `scripts/debug.sh` add the X11 prefix to
  `PKG_CONFIG_PATH` and `CMAKE_PREFIX_PATH`, and reconfigure Meson when
  `build.ninja` is missing instead of only checking for the build directory.
  `scripts/compile.sh` also warns when X11 has not been built.

### Fixed
- Build detects whether the compiler supports C++23 `std::format` and disables
  spdlog's `std_format` option when it does not (for example on GCC 12).
- `scripts/deps.sh` puts the locally built libgpg-error first in `PATH`, so
  gpgme's configure step no longer picks up the system libgpg-error 1.46 when
  it needs 1.47 or newer.

### Security
- Added libsodium guarded memory for secrets via `SecureString` and
  `SecureArray`, with a canary, best effort `MADV_DONTDUMP`, and zeroing on free.
  `sodium_malloc()` locks memory on a best effort basis and can return
  swappable memory if the locked memory limit is exhausted. Both wrappers
  verify locking before use and fail the allocation if locking fails.
- Added `MemoryGuard::harden()` at startup. Disabling dumpability and core
  files and setting `no_new_privs` are best effort: each failure emits a
  warning and startup continues. Startup refuses a detected tracer
  (`TracerPid`) and removes selected `LD_*` and malloc debug variables.
- `secure_clear()` now uses `sodium_memzero()`.
- Git credential input is parsed with `string_view`s into a guarded `SecureString`
  (no `istringstream`/map/`substr` copies); passwords are written via `write(2)`
  instead of `std::cout`, and the ssh macro does the same.
- Short secrets are forced onto the guarded heap (`secure_reserve`) so they
  never sit in the inline small-string buffer.

## [0.6.2] - 2026-11-09

### Added
- Security verification for the GPG macro, checking that the calling process is
  `gpg-agent`, `gpg`, or `gpg2`.

### Security
- GPG pinentry requests are rejected unless the caller is a root-owned GPG
  executable without group/other write access.

## [0.6.1] - 2026-11-09

### Added
- Security verification for the Git and SSH macros, checking that the calling
  process is the expected executable.
- Support for `ssh-add` as an SSH macro caller.

### Changed
- Trusted executable validation now lives in the `Security` class; the
  standalone `trusted_executable.hpp` header was removed.

### Security
- Git and SSH helpers accept only root-owned executables without group/other
  write access.

## [0.6.0] - 2026-11-03

### Added
- Blurred `*` mask for the passphrase field, sized to the typed text and drawn
  with a soft halo so the plaintext stays hidden.

### Changed
- Passphrase prompt now uses a dedicated layout instead of
  `GuiTextInputBox()`, keeping the reveal toggle and Continue/Cancel actions.
- `scripts/compile.sh` configures Meson with `--prefer-static` and
  `--default-library=static`.
- `scripts/deps.sh` builds libassuan with `--disable-doc`.

### Fixed
- Caret remains visible while editing, including when long passphrases scroll
  horizontally.

### Security
- Plaintext passphrase characters are no longer rendered while the masking
  overlay is active.

## [0.5.3] - 2026-11-02

### Added
- `scripts/deps.sh` builds static libgpg-error 1.61, libassuan 3.0.2, and
  gpgme 2.2.0 under `$HOME/opt`.
- `BUILD.md` containing the dependency and build instructions moved out of
  the README.
- Version and C++20 badges to the README.

### Changed
- README now focuses on the project overview, features, security guidance, and
  license.
- `scripts/deps.sh` pins the GPG stack versions and reports the resulting
  pkg-config paths and static library locations.

### Fixed
- SSH askpass wrapper automatically answers new host-key confirmation prompts
  and delegates all other prompts to Methuselah.

## [0.5.2] - 2026-10-28

### Changed
- Git credential mode handles only `git credential get`; `store` and `erase`
  exit without prompting.
- Git credential fields are parsed into a map instead of Boost.PropertyTree.
- `scripts/format.sh` now requires Meson 1.5 or newer and fails with a clear
  error.
- GPG and SSH wrappers `exec` the helper so signals and exit codes propagate.
- `scripts/debug.sh` configures and compiles the debug build before running
  GDB.
- Documented the full Debian build dependencies and Boost 1.90.0 installation.

### Fixed
- `--version` no longer reads past `argv` when no arguments are given.
- Pinentry `CONFIRM` requests report `GPG_ERR_NOT_CONFIRMED` instead of
  always succeeding.
- raygui dependency is supplied via the wrap's `patch_directory`, fixing the
  Meson subproject setup.

### Security
- Instance lock is created in `$XDG_RUNTIME_DIR` (falling back to a per-UID
  file in `/tmp`) with `0600`, `O_NOFOLLOW`, and `O_CLOEXEC`.
- Lock file is no longer unlinked on release, preventing pre-creation attacks.

## [0.5.1] - 2026-08-28

### Added
- SSH agent passphrase mode via `--macro=ssh`.
- `scripts/methuselah-ssh-wrapper` helper script.

### Security
- SSH passphrases are cleared from memory after being written to stdout.

## [0.4.1] - 2026-08-26

### Added
- Signed-distance-field (SDF) shader for high-quality text rendering.
- `--macro=dummy` mode for inspecting the UI.

### Changed
- Added high-DPI window support and scaled the UI for HiDPI displays.
- Expanded the embedded font atlas to cover characters 32 through 255.
- Added a debug log callback for UI diagnostics.

## [0.4.0] - 2026-08-21

### Added
- `--version` command-line option.
- Dedicated modules for application flow, configuration, git credentials, GPG
  decryption, instance locking, logging, path handling, pinentry serving,
  signal handling, UI sessions, and secure memory.

### Changed
- Refactored the monolithic `main.cpp` into focused modules.
- Replaced manual cleanup with RAII wrappers around GPGME and Assuan resources.
- Updated the README to describe the project as a GPG and Git credential helper,
  with the full Arch/Artix build toolchain.

### Security
- Centralized secure clearing of passphrases and decrypted secrets.

## [0.3.2] - 2026-08-21

### Changed
- Merged pinentry dialog state into the application state.
- Dialog title and prompt now come from the active application macro.
- Declared Meson `>= 1.0.1` as the minimum build version.

### Fixed
- Pinentry accept loop now stops when a signal is received.

## [0.3.1] - 2026-08-21

### Added
- `VERSION` file as the single source of the project version.

### Changed
- Removed the deprecated `debug.hpp` logging macros.
- Release builds now enable `-O3`, LTO, stripping, and `NDEBUG`.

## [0.3.0] - 2026-08-20

### Added
- `gpg-error` and `libassuan` library dependencies.
- GPG agent `pinentry-program` wrapper script.
- Assuan pinentry server supporting `SETDESC`, `SETPROMPT`, `SETTITLE`,
  `SETERROR`, `SETTIMEOUT`, `SETREPEAT`, `GETPIN`, and `CONFIRM`.
- Passphrase dialog with timeout, masked input, and secure passphrase handoff.

### Changed
- Release is now the default build type.

### Fixed
- Unknown macros now exit with a failure status.

### Security
- Pinentry passphrases are sent over a confidential Assuan channel and cleared
  from memory after use.

## [0.2.1] - 2026-08-19

### Added
- spdlog-based logging with build-type-specific log levels.

### Changed
- Routed raylib logs through spdlog.
- Normalized process exit codes to `EXIT_SUCCESS` and `EXIT_FAILURE`.

## [0.2.0] - 2026-08-07

### Added
- `--macro=git` and `--macro=gpg` entry points.
- Shared pinentry configuration at `~/.config/pinentry.methuselah`.

### Changed
- Renamed the project description from "git credential helper" to
  "pinentry helper".
- Added Artix/Arch dependency installation instructions.
- Moved the project to the top-level `methuselah/` directory.

### Fixed
- Corrected Boost detection during build setup.

## [0.1.3] - 2026-06-11

### Added
- Git credential protocol parsing and credential handoff.
- Boost-backed INI configuration mapping hosts to GPG files.
- Debug logging macros for development builds.

### Changed
- Lowered the C++ standard to C++20 for older Debian systems.
- Added automatic raygui bootstrap and pinned gpgme 1.23.2 in the build scripts.
- Added automated Boost download and build to the dependency setup.
- Ignored `git credential store` invocations.

### Fixed
- Build issues with Boost, raygui, and gpgme on older distributions.

## [0.1.2] - 2026-05-29

### Added
- GPG decryption through gpgme with a passphrase callback.
- Passphrase-driven git credential unlocking flow.
- Dependency setup script for gpgme.
- `~` and `$HOME` path expansion and canonicalization.

### Security
- Passphrase buffers are explicitly cleared with `explicit_bzero` after use.

## [0.1.1] - 2026-05-29

### Added
- Embedded Hack font and high-quality text rendering with MSAA, mipmaps, and
  trilinear filtering.
- Passphrase input box with Continue/Cancel actions and a secret input toggle.
- Timestamped raylib log callback.

### Fixed
- Corrected GUI component dimensions and layout.

## [0.1.0] - 2026-05-28

### Added
- Initial raylib/raygui fullscreen git credential helper.
- Single-instance lock that focuses an existing window.
- Signal handling and cleanup.
