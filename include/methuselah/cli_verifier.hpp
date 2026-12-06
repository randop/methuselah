#pragma once

#include "methuselah/security.hpp"

#include <sys/stat.h>
#include <sys/types.h>

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace methuselah {

// The wording one CLI's verifier reports. SecurityVerdict only accepts string
// literals, so every entry is built from literals in a constexpr table; that
// keeps the "no dangling reason" guarantee while letting the AWS and Docker
// verifiers share one implementation.
struct CliProfile {
  // Names the CLI in trace logs only ("aws", "docker").
  std::string_view trace_name;

  SecurityVerdict no_parent;
  SecurityVerdict no_installation;
  SecurityVerdict not_trusted_cli;

  TrustedFileVerdicts pin_file;
  SecurityVerdict pin_invalid;
  SecurityVerdict pin_mismatch;

  SecurityVerdict argument_not_allowed;
  SecurityVerdict environment_not_allowed;

  SecurityVerdict ptrace_unavailable;
  SecurityVerdict ptrace_unreadable;
  SecurityVerdict ptrace_too_low;

  SecurityVerdict writable_executable_file;
  SecurityVerdict writable_executable_memory;
  SecurityVerdict anonymous_executable_memory;
  SecurityVerdict untrusted_code;

  SecurityVerdict stdout_not_pipe;
  SecurityVerdict stdout_not_read_by_cli;
};

// Decides whether the process that invoked a credential helper is a genuine,
// untampered instance of one particular CLI. Every check fails closed:
// anything that cannot be inspected is reported with `std::errc::io_error`,
// never as success.
//
// verify() runs the checks every CLI shares, in a fixed order:
//
//  1. ptrace policy: the kernel's Yama ptrace_scope forbids a same-user
//     parent from attaching later (a root-owned waiver file can accept
//     weaker systems).
//  2. No tracer is reported when the caller's TracerPid is checked.
//  3. The running image (/proc/<pid>/exe, by inode, so a path swapped after
//     exec cannot fool it) is the CLI, reached through a chain of components
//     owned by root or the service account, none of them writable by group
//     or others.
//  4. Optionally, its SHA-256 matches a root-owned pin list.
//  5. Its argv does not redirect, weaken, or dump what it does with
//     credentials (CLI policy).
//  6. Its start-up environment and configuration carry no user-controlled
//     loader, interpreter, endpoint, or trust-store overrides (CLI policy).
//  7. Every executable file mapping is trusted, except libffi trampolines,
//     and no mapping is writable and executable or anonymous and executable.
//  8. The caller is still the process inspection started with.
//
// A derived class supplies only what differs between CLIs: its CliProfile
// wording, the forbidden argument, environment and configuration policy, and
// how an installation match is recorded.
//
// Threat model: this decides which *program* receives the credentials. It
// does not defend against a malicious process of the same user that can
// ptrace the CLI; the Yama requirement above is what closes that door.
class CliVerifier {
public:
  struct Options {
    Options() = default;
    explicit Options(std::string name) : required_name(std::move(name)) {}

    // Install locations of the native CLI executable.
    std::vector<std::filesystem::path> candidates;
    // File name every resolved candidate must have (guards against a
    // symlink that resolves to an interpreter or shell).
    std::string required_name;
    // Optional root-owned list of allowed SHA-256 digests (sha256sum format).
    // Absent file: pinning is skipped. Present but unusable: verification
    // faults.
    std::filesystem::path pin_file;
    // UIDs allowed to own the CLI installation. Root is always accepted;
    // default_options() adds the unprivileged `methuselah` service account
    // when it exists. The calling user is never added.
    std::vector<uid_t> install_owners{0};
    // Smallest accepted Yama ptrace_scope (2: only CAP_SYS_PTRACE may attach).
    // Zero or less disables the check, for tests.
    int min_ptrace_scope = 2;
    std::filesystem::path ptrace_scope_file =
        "/proc/sys/kernel/yama/ptrace_scope";
    // When this file exists and passes the root-owned trust rules, a weaker
    // or missing ptrace_scope is accepted. Empty: no waiver.
    std::filesystem::path ptrace_waiver_file;
    // When this file exists and passes the root-owned trust rules, anonymous
    // executable memory is accepted (file-backed writable+executable never
    // is). Empty: no waiver.
    std::filesystem::path anonymous_exec_waiver_file;
  };

  // Resolve a candidate with the runtime installation trust and name checks.
  [[nodiscard]] static std::optional<std::filesystem::path>
  trusted_installation(const std::filesystem::path &candidate,
                       const TrustPolicy &trust,
                       std::string_view required_name);

  virtual ~CliVerifier() = default;

  [[nodiscard]] SecurityVerdict verify(pid_t pid) const;

protected:
  explicit CliVerifier(Options options) : options_(std::move(options)) {}
  // Copyable by the derived classes (they hold only Options), but never
  // through a base reference, which would slice.
  CliVerifier(const CliVerifier &) = default;
  CliVerifier(CliVerifier &&) = default;
  CliVerifier &operator=(const CliVerifier &) = default;
  CliVerifier &operator=(CliVerifier &&) = default;

  // What verify() learns about the caller's executable before trusting any of
  // the rest of its state.
  struct CallerImage {
    struct stat running{}; // identity of the running image, by inode
    std::string exe_link;  // /proc/<pid>/exe
    std::filesystem::path link_target;
    // LD_LIBRARY_PATH value the CLI's own launcher legitimately exports (the
    // official AWS bundle's bootloader does); empty for any other layout.
    std::string launcher_library_path;
  };

  enum class UnsafeMapping {
    none,
    // A file mapping that is writable and executable: never legitimate.
    file_writable_executable,
    // Anonymous memory that is writable and executable, or executable at
    // all. Some libffi builds fall back to this for closures, so a root-owned
    // waiver file can accept it.
    anonymous_writable_executable,
    anonymous_executable,
  };

  // ---- Policy a derived class supplies ------------------------------------

  [[nodiscard]] virtual const CliProfile &profile() const noexcept = 0;

  // Returns the offending argument.
  [[nodiscard]] virtual std::optional<std::string>
  forbidden_argument(const std::vector<std::string> &args) const = 0;

  // `environment` is the raw NUL-separated /proc/<pid>/environ. Returns the
  // offending variable name.
  [[nodiscard]] virtual std::optional<std::string>
  forbidden_environment_entry(std::string_view environment,
                              const CallerImage &caller) const = 0;

  // The CLI's home and configuration files, as it will see them.
  [[nodiscard]] virtual SecurityVerdict
  verify_home(std::string_view environment) const = 0;

  // Called once the running image matched an installation candidate, so a
  // derived class can record what it needs from the match.
  virtual void installation_matched(const std::filesystem::path &candidate,
                                    const std::filesystem::path &trusted,
                                    CallerImage &caller) const;

  // ---- Shared implementation, re-exported by the derived classes ----------

  // Confirms that the verified caller holds a read end of `fd`'s pipe and
  // rejects other readers visible during the /proc scan.
  [[nodiscard]] static SecurityVerdict
  verify_output_channel(const CliProfile &profile, pid_t caller, int fd);

  // Paths of file-backed, executable mappings from /proc/<pid>/maps. A
  // trailing " (deleted)" is preserved so callers can reject it.
  [[nodiscard]] static std::vector<std::string>
  executable_mapping_paths(std::string_view maps);

  // Checks /proc/<pid>/maps for writable executable files and anonymous
  // executable memory ([vdso] and [vsyscall] are exempt).
  [[nodiscard]] static UnsafeMapping unsafe_mapping(std::string_view maps);

  // Parses the content of /proc/sys/kernel/yama/ptrace_scope (0 to 3).
  [[nodiscard]] static std::optional<int>
  parse_ptrace_scope(std::string_view text);

  // Parses sha256sum-style lines ("<64 hex>  <name>"), '#' comments and blank
  // lines allowed. Digests are returned lowercase. Any malformed line makes
  // the whole list invalid (nullopt), as does an empty list.
  [[nodiscard]] static std::optional<std::vector<std::string>>
  parse_pin_file(std::string_view text);

  // Lowercase hex SHA-256 of everything readable from `fd`.
  [[nodiscard]] static std::optional<std::string> sha256_hex(int fd);

  // ---- Helpers for the derived classes' policy ----------------------------

  // Pin file, waiver files and the service-account owner every CLI uses.
  static void apply_common_defaults(Options &options,
                                    std::filesystem::path pin_file);

  // Pops the next NUL-terminated entry off a raw environ block.
  [[nodiscard]] static std::string_view
  next_environment_entry(std::string_view &environment);

  // Exact name, or "NAME*" prefix, match.
  [[nodiscard]] static bool name_matches(std::string_view name,
                                         std::string_view pattern);

  // HOME exactly as the CLI will see it. nullopt when it is missing, empty,
  // has no value, or is given twice (so a scan could look at the wrong place).
  [[nodiscard]] static std::optional<std::string_view>
  home_from_environment(std::string_view environment);

private:
  [[nodiscard]] static SecurityVerdict inspect_caller_executable(pid_t pid,
                                                                 CallerImage &);
  [[nodiscard]] SecurityVerdict verify_ptrace_policy() const;
  [[nodiscard]] SecurityVerdict match_installation(const TrustPolicy &trust,
                                                   CallerImage &caller) const;
  [[nodiscard]] SecurityVerdict verify_pin(const std::string &exe_link) const;
  [[nodiscard]] SecurityVerdict verify_arguments(pid_t pid) const;
  [[nodiscard]] SecurityVerdict
  verify_launch_context(pid_t pid, const CallerImage &) const;
  [[nodiscard]] SecurityVerdict
  verify_memory_maps(pid_t pid, const TrustPolicy &install_trust) const;

  Options options_;
};

} // namespace methuselah
