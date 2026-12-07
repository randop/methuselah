#include "config.h"

#include "methuselah/aws_cli_verifier.hpp"
#include "methuselah/aws_signers.hpp"
#include "methuselah/config.hpp"
#include "methuselah/docker_cli_verifier.hpp"
#include "methuselah/docker_signers.hpp"
#include "methuselah/doctor.hpp"
#include "methuselah/fd_io.hpp"
#include "methuselah/git_helper.hpp"
#include "methuselah/path.hpp"
#include "methuselah/security.hpp"
#include "methuselah/ssh_helper.hpp"
#include "methuselah/text_util.hpp"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <map>
#include <optional>
#include <ostream>
#include <set>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace methuselah {
namespace {

namespace fs = std::filesystem;

constexpr std::size_t kMaxPolicyBytes = 1U << 16;
constexpr const char *kPtraceScope = "/proc/sys/kernel/yama/ptrace_scope";
constexpr const char *kEtcDirectory = "/etc/methuselah";
constexpr const char *kPtraceWaiver = "/etc/methuselah/allow-weak-ptrace";
constexpr const char *kAnonymousExecWaiver =
    "/etc/methuselah/allow-anonymous-exec";

constexpr const char *kAnsiReset = "\x1b[0m";
constexpr const char *kAnsiGreen = "\x1b[32m";
constexpr const char *kAnsiYellow = "\x1b[33m";
constexpr const char *kAnsiRed = "\x1b[31m";
constexpr const char *kAnsiCyan = "\x1b[36m";
constexpr const char *kAnsiBoldBlue = "\x1b[1;34m";

// ---------------------------------------------------------------------------
// System helpers
// ---------------------------------------------------------------------------

// The text of an errno value. Callers capture errno into a local first:
// building the message string can allocate, and nothing guarantees that an
// allocation leaves errno alone.
std::string errno_message(int error) {
  return std::generic_category().message(error);
}

// The outcome of stat(2) or lstat(2) with errno captured at the call site.
struct FileStat {
  struct stat info{};
  int error = 0; // 0 on success, otherwise the errno of the failed call

  [[nodiscard]] bool ok() const noexcept { return error == 0; }
  [[nodiscard]] bool missing() const noexcept { return error == ENOENT; }
};

FileStat stat_path(const fs::path &path, bool follow_symlinks = true) {
  FileStat result;
  const int status = follow_symlinks ? ::stat(path.c_str(), &result.info)
                                     : ::lstat(path.c_str(), &result.info);
  if (status != 0) {
    result.error = errno;
  }
  return result;
}

// Only ENOENT means absent. A dangling symlink is present but cannot pass
// the trust check; other errors inspecting its target are diagnostic failures.
enum class Presence { absent, present, inaccessible };

Presence file_presence(const fs::path &path, std::error_code &ec) {
  ec.clear();
  const auto fail = [&ec](int error) {
    ec = std::error_code(error, std::generic_category());
    return Presence::inaccessible;
  };
  const FileStat link = stat_path(path, false);
  if (!link.ok()) {
    return link.missing() ? Presence::absent : fail(link.error);
  }
  if (S_ISLNK(link.info.st_mode)) {
    const FileStat target = stat_path(path);
    if (!target.ok() && !target.missing()) {
      return fail(target.error);
    }
  }
  return Presence::present;
}

// Reads a file of at most `max_bytes` without ever holding more than one byte
// beyond that limit. A larger file or a read error yields nothing.
std::optional<std::string> read_small_file(const fs::path &path,
                                           std::size_t max_bytes) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    return std::nullopt;
  }
  std::string data(max_bytes + 1, '\0');
  input.read(data.data(), static_cast<std::streamsize>(data.size()));
  if (input.bad()) {
    return std::nullopt;
  }
  data.resize(static_cast<std::size_t>(input.gcount()));
  if (data.size() > max_bytes) {
    return std::nullopt;
  }
  return data;
}

std::optional<fs::path> current_executable() {
  std::error_code ec;
  const fs::path target = fs::read_symlink("/proc/self/exe", ec);
  if (ec) {
    return std::nullopt;
  }
  return target;
}

bool same_executable(const fs::path &a, const fs::path &b) {
  std::error_code ec;
  if (fs::equivalent(a, b, ec) && !ec) {
    return true;
  }
  ec.clear();
  const fs::path canonical_a = fs::weakly_canonical(a, ec);
  if (ec) {
    return false;
  }
  const fs::path canonical_b = fs::weakly_canonical(b, ec);
  return !ec && canonical_a == canonical_b;
}

std::optional<fs::path> find_in_path(std::string_view name) {
  const auto raw = std::getenv("PATH");
  if (raw == nullptr) {
    return std::nullopt;
  }
  std::string_view path(raw);
  for (;;) {
    const std::size_t colon = path.find(':');
    const std::string_view entry = path.substr(0, colon);
    // An empty PATH entry means the current directory.
    const fs::path directory = entry.empty() ? fs::path(".") : fs::path(entry);
    const fs::path candidate = directory / name;
    std::error_code ec;
    if (fs::is_regular_file(candidate, ec) && !ec &&
        ::access(candidate.c_str(), X_OK) == 0) {
      return candidate;
    }
    if (colon == std::string_view::npos) {
      break;
    }
    path.remove_prefix(colon + 1);
  }
  return std::nullopt;
}

// The value of an environment variable, or nothing when it is unset. The
// value may be empty.
std::optional<std::string_view> env_raw(const char *name) {
  const char *value = std::getenv(name);
  if (value == nullptr) {
    return std::nullopt;
  }
  return std::string_view(value);
}

// The value of an environment variable that is set and not empty.
std::optional<std::string_view> env_nonempty(const char *name) {
  const auto value = env_raw(name);
  if (!value || value->empty()) {
    return std::nullopt;
  }
  return value;
}

bool should_colorize(std::ostream &out, DoctorColorMode mode) {
  switch (mode) {
  case DoctorColorMode::never:
    return false;
  case DoctorColorMode::always:
    return true;
  case DoctorColorMode::automatic:
    break;
  }
  if (&out != &std::cout || ::isatty(STDOUT_FILENO) == 0) {
    return false;
  }
  if (env_raw("TERM") == std::string_view("dumb")) {
    return false;
  }
  // https://no-color.org: only a non-empty NO_COLOR disables color.
  return !env_nonempty("NO_COLOR").has_value();
}

// "1 digest", "2 digests".
std::string count_noun(std::size_t count, std::string_view noun) {
  return std::to_string(count) + ' ' + std::string(noun) +
         (count == 1 ? "" : "s");
}

// ---------------------------------------------------------------------------
// Configuration path classification
// ---------------------------------------------------------------------------

bool starts_with_ci(std::string_view text, std::string_view prefix) {
  return text.size() >= prefix.size() &&
         strutil::ascii_iequals(text.substr(0, prefix.size()), prefix);
}

// How the credential flows use a section. Anything that is neither an AWS
// profile nor a Docker registry is a Git host.
enum class SectionKind { git, aws, docker };

SectionKind section_kind(std::string_view section) {
  if (starts_with_ci(section, "aws:")) {
    return SectionKind::aws;
  }
  if (starts_with_ci(section, "docker:") ||
      starts_with_ci(section, "docker-ipv6:")) {
    return SectionKind::docker;
  }
  return SectionKind::git;
}

bool has_unsupported_tilde(std::string_view path) {
  return path.starts_with('~') && path.size() > 1 && path[1] != '/';
}

// Whether `c` continues a shell variable name. This mirrors resolve_path():
// "$HOMEDIR" is another variable and is not expanded, while "$HOME.bak" is.
bool continues_variable_name(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '_';
}

// Whether resolve_path() expands the start of `path` to the account home, so
// that the path no longer depends on the working directory.
bool is_home_anchored(std::string_view path) {
  if (path == "~" || path.starts_with("~/") || path.starts_with("${HOME}")) {
    return true;
  }
  return path.starts_with("$HOME") &&
         (path.size() == 5 || !continues_variable_name(path[5]));
}

// Whether a resolved config path still contains a variable the runtime does
// not expand.
bool has_unexpanded_variable(std::string_view path) {
  return path.find('$') != std::string_view::npos;
}

// ---------------------------------------------------------------------------
// Report output
// ---------------------------------------------------------------------------

constexpr std::size_t kLabelWidth = 8; // the longest label plus one space
constexpr std::string_view kExplanationIndent = "            ";

// Escape terminal controls in text, before adding Doctor's own ANSI codes.
std::string escape_controls(std::string_view text) {
  constexpr std::string_view hex = "0123456789abcdef";
  std::string escaped;
  for (const unsigned char c : text) {
    if (c < 0x20 || c == 0x7f) {
      escaped += "\\x";
      escaped += hex[c >> 4];
      escaped += hex[c & 0xf];
    } else {
      escaped += static_cast<char>(c);
    }
  }
  return escaped;
}

constexpr std::string_view label(DoctorLevel level) {
  switch (level) {
  case DoctorLevel::ok:
    return "OK";
  case DoctorLevel::info:
    return "INFO";
  case DoctorLevel::warning:
    return "WARNING";
  case DoctorLevel::error:
    return "ERROR";
  }
  return "INFO";
}

// WARNING is the longest label; every label must leave room for a space.
static_assert(label(DoctorLevel::warning).size() < kLabelWidth);

constexpr const char *color_code(DoctorLevel level) {
  switch (level) {
  case DoctorLevel::ok:
    return kAnsiGreen;
  case DoctorLevel::info:
    return kAnsiCyan;
  case DoctorLevel::warning:
    return kAnsiYellow;
  case DoctorLevel::error:
    return kAnsiRed;
  }
  return "";
}

// Prints findings as they are reported and keeps the counts that decide the
// summary and the exit status.
class ReportWriter {
public:
  ReportWriter(std::ostream &out, bool color) : out_(out), color_(color) {}

  void header() { out_ << "The doctor will see you now...\n"; }

  void section(std::string_view title) {
    if (started_) {
      out_ << '\n';
    }
    started_ = true;
    std::string heading = "Checking ";
    heading += title;
    heading += "...";
    paint(kAnsiBoldBlue, heading);
    out_ << '\n';
  }

  void add(const DoctorFinding &finding) {
    if (finding.level == DoctorLevel::warning) {
      ++warnings_;
    } else if (finding.level == DoctorLevel::error) {
      ++errors_;
    }
    const std::string_view name = label(finding.level);
    out_ << "  ";
    paint(color_code(finding.level), name);
    out_ << std::string(kLabelWidth - name.size(), ' ')
         << escape_controls(finding.message) << '\n';
    std::string_view text = finding.explanation;
    while (!text.empty()) {
      out_ << kExplanationIndent << escape_controls(strutil::next_line(text))
           << '\n';
    }
  }

  void add(const std::vector<DoctorFinding> &findings) {
    for (const auto &finding : findings) {
      add(finding);
    }
  }

  void ok(std::string message) {
    add({DoctorLevel::ok, std::move(message), {}});
  }

  void info(std::string message, std::string explanation = {}) {
    add({DoctorLevel::info, std::move(message), std::move(explanation)});
  }

  void warning(std::string message, std::string explanation = {}) {
    add({DoctorLevel::warning, std::move(message), std::move(explanation)});
  }

  void error(std::string message, std::string explanation = {}) {
    add({DoctorLevel::error, std::move(message), std::move(explanation)});
  }

  // Prints the summary and returns the exit status: only errors fail.
  [[nodiscard]] int finish() {
    out_ << '\n';
    if (warnings_ == 0 && errors_ == 0) {
      paint(kAnsiGreen, "Everything seems fine, happy credentialing!");
      out_ << '\n';
    }
    summarize(warnings_, "warning", kAnsiYellow);
    summarize(errors_, "error", kAnsiRed);
    return errors_ == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

private:
  void paint(const char *code, std::string_view text) {
    if (color_) {
      out_ << code << escape_controls(text) << kAnsiReset;
    } else {
      out_ << escape_controls(text);
    }
  }

  void summarize(int count, std::string_view noun, const char *code) {
    if (count == 0) {
      return;
    }
    std::string line = count == 1 ? "There is " : "There are ";
    line += count_noun(static_cast<std::size_t>(count), noun);
    line += '!';
    paint(code, line);
    out_ << '\n';
  }

  std::ostream &out_;
  bool color_ = false;
  bool started_ = false;
  int warnings_ = 0;
  int errors_ = 0;
};

const char *status_text(TrustedFileContent::Status status) {
  using Status = TrustedFileContent::Status;
  switch (status) {
  case Status::ok:
    return "ok";
  case Status::absent:
    return "the file does not exist";
  case Status::cannot_inspect:
    return "cannot inspect the file";
  case Status::untrusted:
    return "the file is not root-owned, or is writable by group or others";
  case Status::cannot_open:
    return "cannot open the file";
  case Status::cannot_read:
    return "cannot read the file";
  case Status::too_large:
    return "the file is too large";
  }
  return "unknown error";
}

// ---------------------------------------------------------------------------
// Environment checks
// ---------------------------------------------------------------------------

void check_home_directory(ReportWriter &report, const DoctorOptions &options) {
  const std::string home = options.home.string();
  const FileStat status = stat_path(options.home);
  if (!status.ok()) {
    report.error("cannot inspect the home directory " + home,
                 errno_message(status.error));
    return;
  }
  const struct stat &info = status.info;
  if (!S_ISDIR(info.st_mode)) {
    report.error("the home directory " + home + " is not a directory");
  } else if (info.st_uid != options.uid) {
    report.warning("the home directory " + home + " is not owned by you");
  } else if ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    report.warning("the home directory " + home +
                       " is writable by group or others",
                   "Another account could replace the configuration or "
                   "credential files. Remove group and other write "
                   "permission.");
  } else if (::access(options.home.c_str(), W_OK | X_OK) != 0) {
    report.warning("the home directory " + home + " is not writable");
  } else {
    report.ok("home directory " + home + " looks usable");
  }
}

void check_home_variable(ReportWriter &report, const DoctorOptions &options) {
  const auto env_home = env_nonempty("HOME");
  if (!env_home) {
    report.warning("$HOME is not set",
                   "GnuPG and the CLIs use HOME from the environment, while "
                   "Methuselah finds the configuration through the account "
                   "database. Set HOME to your home directory.");
  } else if (fs::path(*env_home).lexically_normal() !=
             options.home.lexically_normal()) {
    report.warning("$HOME does not match the account home",
                   "Methuselah expands ~ and $HOME with the passwd entry, "
                   "but GnuPG and the CLIs use $HOME. Use the same path to "
                   "avoid reading a different configuration or keyring.");
  } else {
    report.ok("$HOME matches the account home");
  }
}

void check_xdg_config(ReportWriter &report, const DoctorOptions &options) {
  const auto raw = env_nonempty("XDG_CONFIG_HOME");
  if (!raw) {
    return;
  }
  const fs::path xdg(*raw);
  if (xdg.is_relative()) {
    report.warning("XDG_CONFIG_HOME is relative; Methuselah ignores it",
                   "Methuselah always reads ~/.config/methuselah.conf.");
    return;
  }
  if (xdg.lexically_normal() == (options.home / ".config").lexically_normal()) {
    return;
  }
  std::error_code ec;
  if (fs::exists(xdg / "methuselah.conf", ec)) {
    report.warning("found a configuration in XDG_CONFIG_HOME that is ignored",
                   "Methuselah reads only ~/.config/methuselah.conf. Move the "
                   "file there, or leave XDG_CONFIG_HOME unset.");
  }
}

// Warns when none of `names` exists in `gnupg`. A name that cannot even be
// inspected is reported instead, because the keyring may be there.
void check_keyring(ReportWriter &report, const fs::path &gnupg,
                   std::string_view kind,
                   std::initializer_list<std::string_view> names,
                   std::string_view advice) {
  std::string inaccessible;
  for (const std::string_view name : names) {
    const fs::path path = gnupg / name;
    std::error_code ec;
    if (fs::exists(path, ec)) {
      return;
    }
    if (ec && inaccessible.empty()) {
      inaccessible = path.string() + ": " + ec.message();
    }
  }
  if (!inaccessible.empty()) {
    report.warning("cannot inspect the GnuPG " + std::string(kind) + " keyring",
                   escape_controls(inaccessible));
  } else {
    report.warning("no GnuPG " + std::string(kind) + " keyring found in " +
                       gnupg.string(),
                   std::string(advice));
  }
}

void check_gnupg_home(ReportWriter &report, const DoctorOptions &options) {
  const auto raw = env_raw("GNUPGHOME");
  const bool configured = raw && !raw->empty();
  if (raw && raw->empty()) {
    report.warning("GNUPGHOME is set but empty",
                   "GnuPG treats an empty GNUPGHOME specially. Unset it to use "
                   "~/.gnupg, or set it to the absolute path of your keyring.");
  }

  const auto env_home = env_nonempty("HOME");
  const fs::path default_home = env_home ? fs::path(*env_home) : options.home;
  const fs::path gnupg = configured ? fs::path(*raw) : default_home / ".gnupg";
  const std::string display = gnupg.string();
  if (configured && gnupg.is_relative()) {
    report.warning("GNUPGHOME is not an absolute path",
                   "GnuPG resolves relative paths from the current directory. "
                   "Use an absolute path so CLI child processes find the same "
                   "keyring.");
  }

  const FileStat status = stat_path(gnupg);
  if (!status.ok()) {
    if (status.missing()) {
      report.warning("GnuPG home " + display + " is missing",
                     "Decrypting credentials needs a keyring with your private "
                     "key. Import or create the key first.");
    } else {
      report.error("cannot inspect GnuPG home " + display,
                   errno_message(status.error));
    }
    return;
  }
  if (!S_ISDIR(status.info.st_mode)) {
    report.error("GnuPG home " + display + " is not a directory");
    return;
  }
  if (status.info.st_uid != options.uid) {
    report.error("GnuPG home " + display + " is not owned by you");
    return;
  }
  if ((status.info.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
    report.warning("GnuPG home " + display +
                       " is accessible by group or others",
                   "Set the directory permissions to 0700 (owner only).");
  } else {
    report.ok("GnuPG home " + display + " is private");
  }

  check_keyring(report, gnupg, "public",
                {"pubring.kbx", "pubring.gpg", "public-keys.d/pubring.db"},
                "Import the public key the credentials were encrypted for.");
  check_keyring(report, gnupg, "secret", {"private-keys-v1.d", "secring.gpg"},
                "Without your private key the helper cannot decrypt the "
                "credential files.");
}

void check_display(ReportWriter &report) {
  if (env_nonempty("DISPLAY")) {
    report.info("an X11 display is configured");
  } else {
    report.warning("no X11 display configured (DISPLAY is unset or empty)",
                   "The passphrase dialogs use X11/OpenGL. Run the helper from "
                   "a desktop session, or set DISPLAY to the X server (for "
                   "example, ssh -X).");
  }
}

void check_self(ReportWriter &report) {
  const auto self = current_executable();
  if (!self) {
    report.warning("cannot determine the helper executable path",
                   "The caller verification expects the helper itself to be "
                   "installed in a trusted, root-owned location.");
    return;
  }
  if (Security::trusted_executable(*self)) {
    report.ok("helper executable " + self->string() +
              " is in a trusted location");
  } else {
    report.warning("helper executable " + self->string() +
                       " is not in a trusted location",
                   "Install Methuselah under /usr/local/bin or /usr/bin so no "
                   "unprivileged account can replace it. The caller checks "
                   "assume this even though they do not verify the helper.");
  }
}

void check_environment(ReportWriter &report, const DoctorOptions &options) {
  report.section("your environment");
  report.info(std::string(PROJECT_NAME) + " " + PROJECT_VERSION);
  check_home_directory(report, options);
  check_home_variable(report, options);
  check_xdg_config(report, options);
  check_gnupg_home(report, options);
  check_display(report);
  check_self(report);
}

// ---------------------------------------------------------------------------
// Prerequisites
// ---------------------------------------------------------------------------

void check_gpg(ReportWriter &report) {
  std::optional<fs::path> gpg;
  for (const char *candidate : {"/usr/bin/gpg", "/usr/bin/gpg2"}) {
    if (const auto trusted = Security::trusted_executable(candidate)) {
      gpg = trusted;
      break;
    }
  }
  if (!gpg) {
    report.error("no trusted GnuPG executable found in /usr/bin",
                 "Install GnuPG, or make /usr/bin/gpg a root-owned executable. "
                 "Methuselah uses GPGME, which needs the gpg binary.");
  } else {
    report.ok("GnuPG found at " + gpg->string());
  }

  if (const auto agent = Security::trusted_executable("/usr/bin/gpg-agent")) {
    report.ok("gpg-agent found at " + agent->string());
  } else {
    report.warning("gpg-agent was not found at /usr/bin/gpg-agent",
                   "The GPG macro accepts gpg-agent only from /usr/bin. If "
                   "your agent lives elsewhere, the GPG helper will refuse "
                   "its caller.");
  }
}

void check_git(ReportWriter &report) {
  const auto exec_path = GitHelper::execPath();
  if (!exec_path) {
    report.error("no trusted Git executable found in /usr/bin",
                 "Install Git, or make /usr/bin/git a root-owned executable. "
                 "The Git macro needs git-remote-http from that installation.");
    return;
  }
  if (const auto helper = GitHelper::locateRemoteHttp()) {
    report.ok("git-remote-http found at " + helper->string());
  } else {
    report.error("git-remote-http is missing from " + exec_path->string(),
                 "The Git macro is invoked for HTTP(S) remotes. Install the "
                 "git-remote-http helper, which normally ships with Git.");
  }
}

void check_ssh(ReportWriter &report) {
  const auto ssh = SSHhelper::locateBinary("ssh");
  const auto ssh_add = SSHhelper::locateBinary("ssh-add");
  if (ssh && ssh_add) {
    report.ok("OpenSSH found at " + ssh->string());
  } else if (ssh) {
    report.warning("ssh-add was not found at /usr/bin/ssh-add",
                   "The SSH macro accepts ssh-add as a caller as well as ssh. "
                   "Install the OpenSSH client tools.");
  } else if (ssh_add) {
    report.warning("ssh was not found at /usr/bin/ssh",
                   "The SSH macro accepts ssh only from /usr/bin. Install the "
                   "OpenSSH client, or leave the SSH helper unused.");
  } else {
    report.warning("no trusted OpenSSH client found in /usr/bin",
                   "The SSH workflow cannot be used without ssh and ssh-add.");
  }
}

// The wrappers are optional, but when installed the caller runs them to start
// a passphrase dialog, so their path and permissions matter.
bool check_wrapper(ReportWriter &report, std::string_view name,
                   std::string_view purpose, uid_t uid) {
  const auto wrapper = find_in_path(name);
  if (!wrapper) {
    report.info("optional wrapper " + std::string(name) + " is not in PATH",
                "Install scripts/" + std::string(name) +
                    " in a PATH directory to use Methuselah as " +
                    std::string(purpose) + ".");
    return false;
  }
  if (wrapper->is_relative()) {
    report.warning(std::string(name) +
                       " first resolves through a relative PATH entry",
                   "Found " + escape_controls(wrapper->string()) +
                       ". Use an absolute PATH entry so the caller always "
                       "finds the intended wrapper.");
    return true;
  }
  report.add(diagnose_wrapper(*wrapper, uid));
  return true;
}

void check_wrapper_helper(ReportWriter &report) {
  const auto helper = find_in_path("methuselah");
  if (!helper) {
    report.warning("methuselah is not in PATH",
                   "The shipped wrappers run methuselah by name. Install the "
                   "helper in a PATH directory, or edit the wrappers to use an "
                   "absolute path.");
    return;
  }
  if (helper->is_relative()) {
    report.warning("methuselah first resolves through a relative PATH entry",
                   "Found " + escape_controls(helper->string()) +
                       ". The wrappers could run a different program depending "
                       "on their working directory.");
    return;
  }
  const auto self = current_executable();
  if (!self) {
    report.warning("cannot compare methuselah in PATH with this executable",
                   "The helper path could not be read from /proc/self/exe.");
    return;
  }
  if (same_executable(*helper, *self)) {
    report.ok("methuselah in PATH resolves to this executable");
  } else {
    report.warning("methuselah in PATH resolves to another executable",
                   "Found " + escape_controls(helper->string()) +
                       ". The wrappers will run that program instead of this "
                       "Methuselah binary.");
  }
}

void check_wrappers(ReportWriter &report, uid_t uid) {
  const bool gpg = check_wrapper(report, "methuselah-gpg-wrapper",
                                 "gpg-agent's pinentry-program", uid);
  const bool ssh =
      check_wrapper(report, "methuselah-ssh-wrapper", "SSH_ASKPASS", uid);
  if (gpg || ssh) {
    check_wrapper_helper(report);
  }
}

// The display names and documentation of one supported CLI. The installation
// check names the AWS CLI by its major version, while the pin and signer
// findings use the shorter names.
struct CliNames {
  std::string_view installation;
  std::string_view pin;
  std::string_view signers;
  std::string_view docs;
};

constexpr CliNames names_for(DoctorCli cli) {
  switch (cli) {
  case DoctorCli::aws:
    return {"AWS CLI v2", "AWS CLI", "AWS", "docs/aws.md"};
  case DoctorCli::docker:
    return {"Docker CLI", "Docker CLI", "Docker", "docs/docker.md"};
  }
  return {};
}

using TrustedCandidates = std::map<fs::path, FileStat>;

struct CliInspection {
  TrustedCandidates trusted;
  std::vector<std::string> rejected;
  std::vector<std::string> inaccessible;
};

CliInspection inspect_cli(const CliVerifier::Options &options) {
  CliInspection inspection;
  const TrustPolicy policy{options.install_owners};
  for (const auto &candidate : options.candidates) {
    std::error_code ec;
    switch (file_presence(candidate, ec)) {
    case Presence::absent:
      continue;
    case Presence::inaccessible:
      inspection.inaccessible.push_back(candidate.string() + ": " +
                                        ec.message());
      continue;
    case Presence::present:
      break;
    }
    if (const auto trusted = CliVerifier::trusted_installation(
            candidate, policy, options.required_name)) {
      inspection.trusted.try_emplace(*trusted, stat_path(*trusted, false));
    } else {
      inspection.rejected.push_back(candidate.string());
    }
  }
  return inspection;
}

// Says why no installation passed. Locations that could not even be inspected
// are reported on their own, so they add nothing here.
std::string
unusable_installation_explanation(const CliInspection &inspection,
                                  const CliVerifier::Options &options) {
  if (!inspection.rejected.empty()) {
    std::string explanation =
        "These locations were found but failed the trust check:\n";
    for (const auto &rejected : inspection.rejected) {
      explanation += "  - " + escape_controls(rejected) + "\n";
    }
    explanation +=
        "The CLI must be owned by root or the methuselah service account, "
        "through paths with the same ownership and no group or other write "
        "access.\n";
    return explanation;
  }
  if (!inspection.inaccessible.empty()) {
    return {};
  }
  std::string explanation =
      "No supported installation was found. Expected one of:\n";
  for (const auto &candidate : options.candidates) {
    explanation += "  - " + escape_controls(candidate.string()) + "\n";
  }
  return explanation;
}

TrustedCandidates check_cli(ReportWriter &report,
                            const DoctorCliPolicy &policy) {
  const CliNames names = names_for(policy.cli);
  const std::string name(names.installation);
  CliInspection inspection = inspect_cli(policy.options);
  for (const auto &inaccessible : inspection.inaccessible) {
    report.warning(name + " installation location is inaccessible",
                   escape_controls(inaccessible));
  }
  if (!inspection.trusted.empty()) {
    for (const auto &[trusted, status] : inspection.trusted) {
      report.ok(name + " installation is trusted: " + trusted.string());
    }
    return std::move(inspection.trusted);
  }
  report.error(name + " installation is not usable",
               unusable_installation_explanation(inspection, policy.options) +
                   "See " + std::string(names.docs) + ".");
  return {};
}

struct CheckedCli {
  const DoctorCliPolicy &policy;
  TrustedCandidates candidates;
};

std::vector<CheckedCli>
check_clis(ReportWriter &report, const std::vector<DoctorCliPolicy> &policies) {
  std::vector<CheckedCli> checked;
  for (const auto &policy : policies) {
    checked.push_back({policy, check_cli(report, policy)});
  }
  return checked;
}

void check_docker_entrypoint(ReportWriter &report) {
  const auto entry = find_in_path("docker-credential-methuselah");
  if (!entry) {
    report.error("docker-credential-methuselah is not in PATH",
                 "The Docker CLI invokes the helper by that name. Install a "
                 "symlink or copy of Methuselah as "
                 "docker-credential-methuselah. See docs/docker.md.");
    return;
  }
  if (entry->is_relative()) {
    report.error(
        "docker-credential-methuselah first resolves through a relative PATH "
        "entry",
        "Found " + escape_controls(entry->string()) +
            ". Docker rejects relative PATH matches by default. Install "
            "the helper in an absolute PATH directory and remove the "
            "earlier match.");
    return;
  }
  const auto self = current_executable();
  if (self && same_executable(*entry, *self)) {
    report.ok("docker-credential-methuselah resolves to this executable");
  } else {
    report.warning("docker-credential-methuselah resolves to another "
                   "executable",
                   "Found " + escape_controls(entry->string()) +
                       ". The Docker CLI will run that program instead of "
                       "this Methuselah binary.");
  }
}

std::vector<CheckedCli>
check_prerequisites(ReportWriter &report, const ConfigurationReport &config,
                    const std::vector<DoctorCliPolicy> &policies, uid_t uid) {
  report.section("for prerequisites");
  check_gpg(report);
  if (config.uses_git) {
    check_git(report);
  }
  check_ssh(report);
  check_wrappers(report, uid);
  auto checked = check_clis(report, policies);
  if (config.uses_docker) {
    check_docker_entrypoint(report);
  }
  return checked;
}

// ---------------------------------------------------------------------------
// Caller verification
// ---------------------------------------------------------------------------

// The SHA-256 of an installed CLI, hashed through the descriptor that was
// checked so a path swapped in between cannot change what is measured.
std::optional<std::string> hash_executable(const fs::path &path,
                                           const FileStat &expected) {
  if (!expected.ok() || !S_ISREG(expected.info.st_mode)) {
    return std::nullopt;
  }
  const UniqueFd fd(
      ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
  struct stat info{};
  const auto unchanged = [&] {
    return ::fstat(fd.get(), &info) == 0 && S_ISREG(info.st_mode) &&
           info.st_dev == expected.info.st_dev &&
           info.st_ino == expected.info.st_ino &&
           info.st_ctim.tv_sec == expected.info.st_ctim.tv_sec &&
           info.st_ctim.tv_nsec == expected.info.st_ctim.tv_nsec;
  };
  if (!fd.allocated() || !unchanged()) {
    return std::nullopt;
  }
  auto digest = AwsCliVerifier::sha256_hex(fd.get());
  if (!unchanged()) {
    return std::nullopt;
  }
  return digest;
}

void check_pin(ReportWriter &report, const CheckedCli &checked,
               const TrustPolicy &trust) {
  const auto &policy = checked.policy;
  const std::string cli(names_for(policy.cli).pin);
  const fs::path &pin = policy.options.pin_file;
  const TrustedFileContent content =
      Security::read_trusted_file(pin, kMaxPolicyBytes, trust);
  if (content.status == TrustedFileContent::Status::absent) {
    report.warning(cli + " is not pinned",
                   "The pin is optional but recommended. Without it, an "
                   "account that can replace the CLI can make it request and "
                   "use your credentials. See the setup guide for the pin "
                   "command.");
    return;
  }
  if (content.status != TrustedFileContent::Status::ok) {
    report.error("the " + cli + " pin file " + pin.string() + " is unusable",
                 std::string(status_text(content.status)) + ".");
    return;
  }

  const auto pins = AwsCliVerifier::parse_pin_file(content.data);
  if (!pins) {
    report.error("the " + cli + " pin file " + pin.string() + " is malformed",
                 "Use sha256sum format: one 64-digit hex digest per line, with "
                 "optional comments.");
    return;
  }
  report.ok("the " + cli + " pin file lists " +
            count_noun(pins->size(), "digest"));

  // The runtime can match any trusted installation to the running image.
  for (const auto &[candidate, expected] : checked.candidates) {
    const std::string executable =
        "the " + cli + " executable " + candidate.string();
    const auto digest = hash_executable(candidate, expected);
    if (!digest) {
      report.error("pin check did not complete for " + executable,
                   "The announced executable could not be measured.");
    } else if (std::find(pins->begin(), pins->end(), *digest) == pins->end()) {
      report.error(executable + " does not match any pinned digest");
    } else {
      report.ok(executable + " matches a pinned digest");
    }
  }
}

// `Signers` is AwsSigners or DockerSigners: both parse the same file layout
// into their own entry types.
template <typename Signers>
void check_signer_file(ReportWriter &report, const fs::path &file,
                       std::string_view cli, const TrustPolicy &trust) {
  const std::string name(cli);
  const TrustedFileContent content =
      Security::read_trusted_file(file, kMaxPolicyBytes, trust);
  if (content.status == TrustedFileContent::Status::absent) {
    report.info(name + " signature policy is absent",
                "Encrypted files are not required to be signed. Signing is "
                "optional, but it prevents a replaced file from supplying "
                "credentials of its author's choosing.");
    return;
  }
  if (content.status != TrustedFileContent::Status::ok) {
    report.error("the " + name + " signer policy " + file.string() +
                     " is unusable",
                 std::string(status_text(content.status)) + ".");
    return;
  }

  const auto entries = Signers::parse(content.data);
  if (!entries) {
    report.error("the " + name + " signer policy " + file.string() +
                     " is malformed",
                 "Each line must be '<name> <40 or 64 hex digit "
                 "fingerprint>'.");
  } else {
    report.ok("the " + name + " signer policy lists " +
              count_noun(entries->size(), "key"));
  }
}

void check_signers(ReportWriter &report, const DoctorCliPolicy &policy,
                   const TrustPolicy &trust) {
  const std::string_view cli = names_for(policy.cli).signers;
  if (policy.cli == DoctorCli::aws) {
    check_signer_file<AwsSigners>(report, policy.signer_file, cli, trust);
  } else {
    check_signer_file<DockerSigners>(report, policy.signer_file, cli, trust);
  }
}

void check_ptrace(ReportWriter &report) {
  const std::string waiver(kPtraceWaiver);
  // The runtime accepts a trusted waiver before it looks at ptrace_scope, so a
  // system without Yama can still use the AWS and Docker helpers.
  std::error_code ec;
  const auto presence = file_presence(kPtraceWaiver, ec);
  if (presence == Presence::inaccessible) {
    report.error("cannot inspect the ptrace waiver", ec.message());
  }
  const bool waiver_present = presence == Presence::present;
  if (waiver_present && Security::trusted_file(kPtraceWaiver)) {
    report.warning("the ptrace waiver is active",
                   "The root-owned " + waiver +
                       " lets the AWS and Docker helpers skip the Yama "
                       "ptrace_scope 2 check. Any same-user process can then "
                       "attach to the CLI and defeat the caller checks. "
                       "Remove the waiver if possible. See docs/ptrace.md.");
    return;
  }

  const auto text = read_small_file(kPtraceScope, 64);
  if (!text) {
    std::string explanation = "The AWS and Docker helpers require " +
                              std::string(kPtraceScope) +
                              " to be readable and set to 2 or 3. See "
                              "docs/ptrace.md.";
    if (waiver_present) {
      explanation +=
          " The waiver exists but is not trusted, so the helper ignores it.";
    }
    report.error("cannot read Yama ptrace_scope", std::move(explanation));
    return;
  }
  const auto scope = AwsCliVerifier::parse_ptrace_scope(*text);
  if (!scope) {
    report.error("Yama ptrace_scope is unreadable",
                 "Expected a number from 0 to 3 in " +
                     std::string(kPtraceScope) + ".");
    return;
  }
  if (*scope >= 2) {
    report.ok("Yama ptrace_scope is " + std::to_string(*scope));
    return;
  }

  if (!waiver_present) {
    report.error("Yama ptrace_scope is " + std::to_string(*scope) +
                     ", but the AWS and Docker helpers require 2 or 3",
                 "Set kernel.yama.ptrace_scope=2, or install the root-owned "
                 "waiver " +
                     waiver +
                     " and accept that same-user processes can defeat the "
                     "caller checks. See docs/ptrace.md.");
    return;
  }
  report.error("Yama ptrace_scope is " + std::to_string(*scope) +
                   " and the ptrace waiver is not trusted",
               "The AWS and Docker helpers fail closed. Make " + waiver +
                   " a root-owned regular file that is not writable by group "
                   "or others, or set kernel.yama.ptrace_scope=2.");
}

void check_etc_directory(ReportWriter &report) {
  const std::string directory(kEtcDirectory);
  std::error_code ec;
  switch (file_presence(kEtcDirectory, ec)) {
  case Presence::absent:
    return;
  case Presence::inaccessible:
    report.error("cannot inspect policy directory " + directory, ec.message());
    return;
  case Presence::present:
    break;
  }
  if (Security::trusted_directory(kEtcDirectory)) {
    report.ok("policy directory " + directory + " is trusted");
  } else {
    report.error("policy directory " + directory + " is not trusted",
                 "Make " + directory +
                     " owned by root and not writable by group or others. "
                     "Pins and signer policies fail closed when the "
                     "directory is not trusted.");
  }
}

void check_waiver(ReportWriter &report, const fs::path &file,
                  std::string_view description, const TrustPolicy &trust) {
  if (file.empty()) {
    return;
  }
  const std::string name(description);
  std::error_code ec;
  switch (file_presence(file, ec)) {
  case Presence::absent:
    return;
  case Presence::inaccessible:
    report.error("cannot inspect the " + name + " waiver",
                 escape_controls(file.string() + ": " + ec.message()));
    return;
  case Presence::present:
    break;
  }
  if (Security::trusted_file(file, trust)) {
    report.warning(name + " waiver is active",
                   "The helper accepts the condition this waiver covers. "
                   "Review whether you still need it.");
  } else {
    report.warning(name + " waiver exists but is not trusted",
                   "The helper ignores it. If you meant to allow this "
                   "condition, make the waiver a root-owned regular file that "
                   "is not writable by group or others; otherwise remove it.");
  }
}

void check_caller_policies(ReportWriter &report, const fs::path &waiver,
                           const std::vector<CheckedCli> &checked,
                           const TrustPolicy &trust) {
  check_waiver(report, waiver, "anonymous executable memory", trust);
  for (const auto &cli : checked) {
    check_pin(report, cli, trust);
    check_signers(report, cli.policy, trust);
  }
}

void check_caller_verification(ReportWriter &report,
                               const std::vector<CheckedCli> &checked) {
  if (checked.empty()) {
    return;
  }
  report.section("caller verification");
  check_ptrace(report);
  check_etc_directory(report);
  check_caller_policies(report, kAnonymousExecWaiver, checked, TrustPolicy{});
}

// The CLIs the configuration uses, with the policy files the helpers read.
std::vector<DoctorCliPolicy>
configured_cli_policies(const ConfigurationReport &config) {
  std::vector<DoctorCliPolicy> policies;
  if (config.uses_aws) {
    policies.push_back({DoctorCli::aws, AwsCliVerifier::default_options(),
                        AwsSigners::default_file()});
  }
  if (config.uses_docker) {
    policies.push_back({DoctorCli::docker, DockerCliVerifier::default_options(),
                        DockerSigners::default_file()});
  }
  return policies;
}

// ---------------------------------------------------------------------------
// Configuration diagnosis
// ---------------------------------------------------------------------------

void add_finding(ConfigurationReport &report, DoctorLevel level,
                 std::string message, std::string explanation = {}) {
  report.findings.push_back(
      DoctorFinding{level, std::move(message), std::move(explanation)});
}

// One finding about an encrypted credential file, checked the way the runtime
// opens it. Every path through the checks ends in exactly one finding, with
// the first problem found taking precedence.
DoctorFinding credential_file_finding(const fs::path &path,
                                      std::string_view section, uid_t uid,
                                      bool reject_symlink) {
  const std::string prefix =
      "[" + std::string(section) + "] gpgfile " + path.string();
  const auto problem = [](std::string message, std::string explanation = {}) {
    return DoctorFinding{DoctorLevel::error, std::move(message),
                         std::move(explanation)};
  };

  FileStat file = stat_path(path, false);
  if (!file.ok()) {
    if (file.missing()) {
      return problem(prefix + " does not exist",
                     "Create and encrypt the credential file, or correct the "
                     "path in ~/.config/methuselah.conf.");
    }
    return problem("cannot inspect " + prefix, errno_message(file.error));
  }
  const bool is_symlink = S_ISLNK(file.info.st_mode);
  if (is_symlink) {
    if (reject_symlink) {
      return problem(prefix + " is a symlink",
                     "The AWS and Docker helpers open the final path "
                     "component with O_NOFOLLOW. Point gpgfile at the "
                     "encrypted file itself instead of a link.");
    }
    // Git canonicalizes the path before opening it, so a final symlink is
    // accepted there. Inspect the target with the same rules.
    file = stat_path(path);
    if (!file.ok()) {
      return problem("cannot inspect the target of " + prefix,
                     errno_message(file.error));
    }
  }
  const struct stat &info = file.info;
  if (!S_ISREG(info.st_mode)) {
    return problem(prefix + " is not a regular file",
                   "The helper only reads a regular encrypted file.");
  }
  const auto unreadable = [&]() -> std::optional<DoctorFinding> {
    if (::access(path.c_str(), R_OK) == 0) {
      return std::nullopt;
    }
    const int error = errno;
    return problem(prefix + " is not readable", errno_message(error));
  };
  if (!reject_symlink) {
    if (auto finding = unreadable()) {
      return *finding;
    }
  }
  if (info.st_uid != uid) {
    if (reject_symlink) {
      return problem(prefix + " is not owned by you",
                     "The helper refuses a file owned by another account. "
                     "Change the owner to your account.");
    }
    return {DoctorLevel::warning, prefix + " is not owned by you",
            "Git can read this file. Keep it under your control or owned by "
            "a trusted account such as root."};
  }
  if ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    return {reject_symlink ? DoctorLevel::error : DoctorLevel::warning,
            prefix + " is writable by group or others",
            "Another account could replace the encrypted credentials. "
            "Set the file permissions to 0600 (owner read and write only)."};
  }
  if (reject_symlink) {
    if (auto finding = unreadable()) {
      return *finding;
    }
  }
  if (info.st_size == 0) {
    return {DoctorLevel::warning, prefix + " is empty",
            "There is nothing to decrypt. Encrypt the credential file again."};
  }
  return {DoctorLevel::ok,
          prefix + (is_symlink ? " is a symlink to a readable file"
                               : " is readable"),
          {}};
}

// One finding about an optional wrapper script. A wrapper handles secrets, so
// another account being able to replace it is a risk even though the script
// itself is not secret.
DoctorFinding wrapper_script_finding(const fs::path &path, uid_t uid) {
  const std::string prefix = "wrapper " + path.string();
  const auto problem = [](DoctorLevel level, std::string message,
                          std::string explanation) {
    return DoctorFinding{level, std::move(message), std::move(explanation)};
  };

  const FileStat file = stat_path(path);
  if (!file.ok()) {
    if (file.missing()) {
      return problem(DoctorLevel::error, prefix + " does not exist",
                     "Install the wrapper from the scripts directory, or "
                     "remove it from PATH.");
    }
    return problem(DoctorLevel::error, "cannot inspect " + prefix,
                   errno_message(file.error));
  }
  const struct stat &info = file.info;
  if (!S_ISREG(info.st_mode)) {
    return problem(DoctorLevel::error, prefix + " is not a regular file",
                   "A wrapper must be a regular script or executable.");
  }
  if (::access(path.c_str(), X_OK) != 0) {
    return problem(DoctorLevel::error, prefix + " is not executable",
                   "The caller runs the wrapper directly. Run: chmod +x " +
                       path.string());
  }
  if (info.st_uid != uid && info.st_uid != 0) {
    return problem(DoctorLevel::warning,
                   prefix + " is not owned by you or root",
                   "Another account could change what the wrapper executes "
                   "while it handles your passphrase. Keep the wrapper owned "
                   "by yourself or root.");
  }
  if ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    return problem(DoctorLevel::warning,
                   prefix + " is writable by group or others",
                   "Another account could change what the wrapper executes "
                   "while it handles your passphrase. Remove group and other "
                   "write permission.");
  }
  return {
      DoctorLevel::ok, prefix + " is executable and privately writable", {}};
}

void check_obsolete_configuration(ConfigurationReport &report,
                                  const fs::path &home) {
  const fs::path obsolete = home / ".config" / "pinentry.methuselah";
  std::error_code ec;
  if (fs::exists(obsolete, ec)) {
    add_finding(report, DoctorLevel::warning,
                "found obsolete configuration " + obsolete.string(),
                "Methuselah reads only ~/.config/methuselah.conf. Move any "
                "settings from the old pinentry configuration to the new "
                "file.");
  }
}

// Inspect and parse the same opened file. Nonblocking open prevents a FIFO
// from stalling Doctor before it can check the file type.
std::optional<Config> load_configuration(ConfigurationReport &report,
                                         const DoctorOptions &options) {
  const std::string name = "configuration file " + options.config_path.string();
  const UniqueFd fd(
      ::open(options.config_path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
  if (!fd.allocated()) {
    const int error = errno;
    if (error == ENOENT) {
      add_finding(report, DoctorLevel::warning, name + " is missing",
                  "The Git, AWS and Docker macros need it. Create "
                  "~/.config/methuselah.conf with one [host] section per "
                  "credential file. Methuselah does not read "
                  "XDG_CONFIG_HOME.");
    } else {
      add_finding(report, DoctorLevel::error, "cannot inspect " + name,
                  errno_message(error));
    }
    return std::nullopt;
  }
  report.present = true;

  struct stat info{};
  if (::fstat(fd.get(), &info) != 0) {
    const int error = errno;
    add_finding(report, DoctorLevel::error, "cannot inspect " + name,
                errno_message(error));
    return std::nullopt;
  }
  if (!S_ISREG(info.st_mode)) {
    add_finding(report, DoctorLevel::error, name + " is not a regular file");
    return std::nullopt;
  }
  if (info.st_uid != options.uid) {
    add_finding(report, DoctorLevel::error, name + " is not owned by you",
                "The helper reads configuration as your account. Change the "
                "owner back to yourself.");
  }
  if ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    add_finding(report, DoctorLevel::error,
                name + " is writable by group or others",
                "Another account could redirect the helper to different "
                "credential files. Remove group and other write permission.");
  }
  if (info.st_size == 0) {
    add_finding(report, DoctorLevel::warning, name + " is empty",
                "It has no host sections, so the Git, AWS and Docker macros "
                "cannot find a credential file.");
    return std::nullopt;
  }
  const std::string unparsable = name + " cannot be parsed";
  try {
    const auto contents = read_all(fd.get(), std::string().max_size());
    if (contents) {
      return Config::parse(*contents);
    }
    add_finding(report, DoctorLevel::error, unparsable,
                "Check that the file is readable.");
  } catch (const ConfigValueError &ex) {
    add_finding(report, DoctorLevel::error, unparsable, ex.what());
  } catch (const std::exception &) {
    add_finding(report, DoctorLevel::error, unparsable,
                "Check that the file is readable and uses valid INI syntax.");
  }
  return std::nullopt;
}

void report_ignored_keys(ConfigurationReport &report, const Config &config) {
  for (const auto &[section, key] : config.ignored_keys()) {
    add_finding(report, DoctorLevel::warning,
                "unknown key '" + key + "' in [" + section + "]",
                strutil::ascii_iequals(section, "ui")
                    ? "The [ui] section accepts fps, project_tag and theme. "
                      "Unknown keys are ignored."
                    : "Host sections accept only gpgfile. The key is ignored.");
  }
}

// Records which tools the section needs, so the other checks know what to
// look for.
void note_section_kind(ConfigurationReport &report, std::string_view section) {
  switch (section_kind(section)) {
  case SectionKind::aws:
    report.uses_aws = true;
    if (!AwsSigners::valid_profile_name(section.substr(4))) {
      add_finding(report, DoctorLevel::warning,
                  "[" + std::string(section) +
                      "] is not a valid AWS profile section",
                  "The profile name must be 1 to 64 characters from letters, "
                  "digits, '_', '-', '.' or '@'.");
    }
    break;
  case SectionKind::docker:
    report.uses_docker = true;
    break;
  case SectionKind::git:
    report.uses_git = true;
    break;
  }
}

// Expands the section's gpgfile the way the runtime does and flags paths whose
// meaning depends on the caller. Returns nothing when the section cannot be
// checked any further.
std::optional<fs::path> resolve_gpg_file(ConfigurationReport &report,
                                         const Config::Entry &entry) {
  const std::string section = "[" + entry.section + "]";
  if (entry.gpg_file.empty()) {
    add_finding(report, DoctorLevel::error, section + " has no gpgfile",
                "Add a gpgfile= line with the path to the encrypted "
                "credentials.");
    return std::nullopt;
  }

  fs::path resolved;
  try {
    resolved = resolve_path(entry.gpg_file,
                            section_kind(entry.section) == SectionKind::git);
  } catch (const std::exception &ex) {
    add_finding(report, DoctorLevel::error,
                "cannot resolve " + section + " gpgfile " + entry.gpg_file,
                escape_controls(ex.what()));
    return std::nullopt;
  }

  if (has_unsupported_tilde(entry.gpg_file)) {
    add_finding(report, DoctorLevel::warning,
                section + " gpgfile uses an unsupported ~user path",
                "Methuselah expands only ~/ and $HOME. Use an absolute path "
                "or a path under your own home.");
  } else if (fs::path(entry.gpg_file).is_relative() &&
             !is_home_anchored(entry.gpg_file)) {
    add_finding(report, DoctorLevel::warning,
                section + " gpgfile is a relative path",
                "The helper resolves it from the caller's working "
                "directory, which differs between Git, AWS and Docker. Use "
                "an absolute path.");
  }
  if (has_unexpanded_variable(resolved.string())) {
    add_finding(report, DoctorLevel::warning,
                section + " gpgfile contains an unexpanded variable",
                "Methuselah expands only $HOME and ${HOME}. Use an absolute "
                "path for other variables.");
  }
  return resolved;
}

void inspect_host_sections(ConfigurationReport &report, const Config &config,
                           uid_t uid) {
  // Report empty sections without letting them hide the first section with
  // keys, which is the one runtime lookup uses.
  std::set<std::string> seen_sections;
  // A file shared by several sections is reported once per way it is opened.
  std::set<std::pair<std::string, bool>> inspected;
  for (const auto &entry : config.entries()) {
    const auto name = strutil::ascii_lower(entry.section);
    if (seen_sections.contains(name)) {
      continue;
    }
    if (!entry.empty_section) {
      seen_sections.insert(name);
    }
    note_section_kind(report, entry.section);
    const auto resolved = resolve_gpg_file(report, entry);
    if (!resolved) {
      continue;
    }
    const bool reject_symlink = section_kind(entry.section) != SectionKind::git;
    if (inspected.insert({resolved->string(), reject_symlink}).second) {
      report.findings.push_back(credential_file_finding(
          *resolved, entry.section, uid, reject_symlink));
    }
  }

  if (config.entries().empty()) {
    add_finding(report, DoctorLevel::info, "configuration has no host sections",
                "Git, AWS and Docker need a "
                "host section with a gpgfile.");
  }
}

} // namespace

int run_doctor_cli_checks(std::ostream &out, const fs::path &waiver,
                          const std::vector<DoctorCliPolicy> &policies,
                          const TrustPolicy &trust) {
  ReportWriter report(out, false);
  const auto checked = check_clis(report, policies);
  check_caller_policies(report, waiver, checked, trust);
  return report.finish();
}

std::vector<DoctorFinding> diagnose_credential_file(const fs::path &path,
                                                    std::string_view section,
                                                    uid_t uid,
                                                    bool reject_symlink) {
  std::vector<DoctorFinding> findings;
  findings.push_back(
      credential_file_finding(path, section, uid, reject_symlink));
  return findings;
}

std::vector<DoctorFinding> diagnose_wrapper(const fs::path &path, uid_t uid) {
  return {wrapper_script_finding(path, uid)};
}

ConfigurationReport diagnose_configuration(const DoctorOptions &options) {
  ConfigurationReport report;
  check_obsolete_configuration(report, options.home);
  const auto config = load_configuration(report, options);
  if (!config) {
    return report;
  }
  report_ignored_keys(report, *config);
  report.parsed = true;
  add_finding(report, DoctorLevel::ok,
              "configuration file " + options.config_path.string() +
                  " parsed successfully");
  inspect_host_sections(report, *config, options.uid);
  return report;
}

int run_doctor(std::ostream &out, DoctorColorMode color) {
  ReportWriter report(out, should_colorize(out, color));
  report.header();

  fs::path home;
  try {
    home = home_path();
  } catch (const std::exception &ex) {
    report.section("your environment");
    report.error("cannot determine the home directory",
                 escape_controls(ex.what()));
    return report.finish();
  }

  const DoctorOptions options{home, home / ".config" / "methuselah.conf",
                              ::getuid()};
  const ConfigurationReport config = diagnose_configuration(options);
  const std::vector<DoctorCliPolicy> policies = configured_cli_policies(config);

  check_environment(report, options);
  report.section("your configuration");
  report.add(config.findings);
  const auto checked =
      check_prerequisites(report, config, policies, options.uid);
  check_caller_verification(report, checked);

  return report.finish();
}

} // namespace methuselah
