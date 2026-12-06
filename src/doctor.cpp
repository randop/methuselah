#include "config.h"

#include "methuselah/doctor.hpp"

#include "methuselah/aws_cli_verifier.hpp"
#include "methuselah/aws_signers.hpp"
#include "methuselah/config.hpp"
#include "methuselah/docker_cli_verifier.hpp"
#include "methuselah/docker_signers.hpp"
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
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <optional>
#include <ostream>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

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

bool starts_with_ci(std::string_view text, std::string_view prefix) {
  return text.size() >= prefix.size() &&
         strutil::ascii_iequals(text.substr(0, prefix.size()), prefix);
}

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

void add(ConfigurationReport &report, DoctorLevel level, std::string message,
         std::string explanation = {}) {
  report.findings.push_back(
      DoctorFinding{level, std::move(message), std::move(explanation)});
}

std::optional<std::string> read_small_file(const fs::path &path,
                                           std::size_t max_bytes) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    return std::nullopt;
  }
  std::string data((std::istreambuf_iterator<char>(input)),
                   std::istreambuf_iterator<char>());
  if (data.size() > max_bytes) {
    return std::nullopt;
  }
  return data;
}

// Only ENOENT means absent. A dangling symlink is present but cannot pass
// the trust check; other errors inspecting its target are diagnostic failures.
enum class Presence { absent, present, inaccessible };

Presence file_presence(const fs::path &path, std::error_code &ec) {
  struct stat info{};
  ec.clear();
  if (::lstat(path.c_str(), &info) != 0) {
    const int error = errno;
    ec = std::error_code(error, std::generic_category());
    return error == ENOENT ? Presence::absent : Presence::inaccessible;
  }
  if (S_ISLNK(info.st_mode) && ::stat(path.c_str(), &info) != 0 &&
      errno != ENOENT) {
    ec = std::error_code(errno, std::generic_category());
    return Presence::inaccessible;
  }
  return Presence::present;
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
  const char *raw = std::getenv("PATH");
  if (raw == nullptr) {
    return std::nullopt;
  }
  std::string_view path(raw);
  for (;;) {
    const std::size_t colon = path.find(':');
    const std::string_view entry = path.substr(0, colon);
    const fs::path directory =
        entry.empty() ? fs::path(".") : fs::path(std::string(entry));
    const fs::path candidate = directory / std::string(name);
    std::error_code ec;
    if (fs::is_regular_file(candidate, ec) && !ec &&
        ::access(candidate.c_str(), X_OK) == 0) {
      const fs::path absolute = fs::absolute(candidate, ec);
      return ec ? candidate : absolute;
    }
    if (colon == std::string_view::npos) {
      break;
    }
    path.remove_prefix(colon + 1);
  }
  return std::nullopt;
}

bool has_unsupported_tilde(std::string_view path) {
  return path.starts_with('~') && path.size() > 1 && path[1] != '/';
}

bool is_home_anchored(std::string_view path) {
  return path == "~" || path.starts_with("~/") || path == "$HOME" ||
         path.starts_with("$HOME/") || path == "${HOME}" ||
         path.starts_with("${HOME}/");
}

// Whether a config path contains a variable the runtime does not expand.
bool has_unexpanded_variable(std::string_view path) {
  for (std::size_t i = 0; i < path.size(); ++i) {
    if (path[i] == '$') {
      return true;
    }
  }
  return false;
}

bool should_colorize(std::ostream &out, DoctorColorMode mode) {
  if (mode == DoctorColorMode::never) {
    return false;
  }
  if (mode == DoctorColorMode::always) {
    return true;
  }
  if (&out != &std::cout || ::isatty(STDOUT_FILENO) == 0) {
    return false;
  }
  const char *term = std::getenv("TERM");
  if (term != nullptr && std::strcmp(term, "dumb") == 0) {
    return false;
  }
  const char *no_color = std::getenv("NO_COLOR");
  return no_color == nullptr || *no_color == '\0';
}

class Report {
public:
  Report(std::ostream &out, bool color) : out_(out), color_(color) {}

  void header() { out_ << "The doctor will see you now...\n"; }

  void section(std::string_view title) {
    if (started_) {
      out_ << '\n';
    }
    started_ = true;
    if (color_) {
      out_ << kAnsiBoldBlue;
    }
    out_ << "Checking " << title << "...";
    if (color_) {
      out_ << kAnsiReset;
    }
    out_ << '\n';
  }

  void add(const DoctorFinding &finding) {
    switch (finding.level) {
    case DoctorLevel::ok:
      ++ok_;
      break;
    case DoctorLevel::info:
      ++info_;
      break;
    case DoctorLevel::warning:
      ++warnings_;
      break;
    case DoctorLevel::error:
      ++errors_;
      break;
    }
    const std::string_view name = label(finding.level);
    out_ << "  ";
    if (color_) {
      out_ << color_code(finding.level);
    }
    out_ << name;
    if (color_) {
      out_ << kAnsiReset;
    }
    out_ << std::string(8 - name.size(), ' ') << finding.message << '\n';
    if (finding.explanation.empty()) {
      return;
    }
    std::string_view text = finding.explanation;
    while (!text.empty()) {
      out_ << "            " << strutil::next_line(text) << '\n';
    }
  }

  void add(const std::vector<DoctorFinding> &findings) {
    for (const auto &finding : findings) {
      add(finding);
    }
  }

  void add(DoctorLevel level, std::string message,
           std::string explanation = {}) {
    add(DoctorFinding{level, std::move(message), std::move(explanation)});
  }

  void ok(std::string message) { add(DoctorLevel::ok, std::move(message)); }

  void info(std::string message, std::string explanation = {}) {
    add(DoctorLevel::info, std::move(message), std::move(explanation));
  }

  void warning(std::string message, std::string explanation = {}) {
    add(DoctorLevel::warning, std::move(message), std::move(explanation));
  }

  void error(std::string message, std::string explanation = {}) {
    add(DoctorLevel::error, std::move(message), std::move(explanation));
  }

  [[nodiscard]] int finish() {
    out_ << '\n';
    if (warnings_ == 0 && errors_ == 0) {
      if (color_) {
        out_ << kAnsiGreen;
      }
      out_ << "Everything seems fine, happy credentialing!";
      if (color_) {
        out_ << kAnsiReset;
      }
      out_ << '\n';
    } else {
      if (warnings_ > 0) {
        if (color_) {
          out_ << kAnsiYellow;
        }
        out_ << "There " << (warnings_ == 1 ? "is " : "are ") << warnings_
             << (warnings_ == 1 ? " warning" : " warnings") << "!";
        if (color_) {
          out_ << kAnsiReset;
        }
        out_ << '\n';
      }
      if (errors_ > 0) {
        if (color_) {
          out_ << kAnsiRed;
        }
        out_ << "There " << (errors_ == 1 ? "is " : "are ") << errors_
             << (errors_ == 1 ? " error" : " errors") << "!";
        if (color_) {
          out_ << kAnsiReset;
        }
        out_ << '\n';
      }
    }
    return errors_ == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }

private:
  static const char *color_code(DoctorLevel level) {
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

  static const char *label(DoctorLevel level) {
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

  std::ostream &out_;
  bool color_ = false;
  bool started_ = false;
  int ok_ = 0;
  int info_ = 0;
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

void check_home(Report &report, const DoctorOptions &options) {
  struct stat info{};
  if (::stat(options.home.c_str(), &info) != 0) {
    report.error("cannot inspect the home directory " + options.home.string(),
                 std::strerror(errno));
    return;
  }
  if (!S_ISDIR(info.st_mode)) {
    report.error("the home directory " + options.home.string() +
                 " is not a directory");
    return;
  }
  if (info.st_uid != options.uid) {
    report.warning("the home directory " + options.home.string() +
                   " is not owned by you");
  } else if ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    report.warning("the home directory " + options.home.string() +
                       " is writable by group or others",
                   "Another account could replace the configuration or "
                   "credential files. Remove group and other write "
                   "permission.");
  } else if (::access(options.home.c_str(), W_OK | X_OK) != 0) {
    report.warning("the home directory " + options.home.string() +
                   " is not writable");
  } else {
    report.ok("home directory " + options.home.string() + " looks usable");
  }

  const char *raw_home = std::getenv("HOME");
  if (raw_home == nullptr || *raw_home == '\0') {
    report.warning("$HOME is not set",
                   "GnuPG and the CLIs use HOME from the environment, while "
                   "Methuselah finds the configuration through the account "
                   "database. Set HOME to your home directory.");
  } else {
    const fs::path env_home(raw_home);
    if (env_home.lexically_normal() != options.home.lexically_normal()) {
      report.warning("$HOME does not match the account home",
                     "Methuselah expands ~ and $HOME with the passwd entry, "
                     "but GnuPG and the CLIs use $HOME. Use the same path to "
                     "avoid reading a different configuration or keyring.");
    } else {
      report.ok("$HOME matches the account home");
    }
  }
}

void check_xdg_config(Report &report, const DoctorOptions &options) {
  const char *raw = std::getenv("XDG_CONFIG_HOME");
  if (raw == nullptr || *raw == '\0') {
    return;
  }
  const fs::path xdg(raw);
  if (xdg.is_relative()) {
    report.warning("XDG_CONFIG_HOME is relative; Methuselah ignores it",
                   "Methuselah always reads ~/.config/methuselah.conf.");
    return;
  }
  if (xdg.lexically_normal() == (options.home / ".config").lexically_normal()) {
    return;
  }
  std::error_code ec;
  if (fs::exists(xdg / "methuselah.conf", ec) && !ec) {
    report.warning("found a configuration in XDG_CONFIG_HOME that is ignored",
                   "Methuselah reads only ~/.config/methuselah.conf. Move the "
                   "file there, or leave XDG_CONFIG_HOME unset.");
  }
}

void check_gnupg_home(Report &report, const DoctorOptions &options) {
  const char *raw = std::getenv("GNUPGHOME");
  const bool configured = raw != nullptr && *raw != '\0';
  if (raw != nullptr && *raw == '\0') {
    report.warning("GNUPGHOME is set but empty",
                   "GnuPG treats an empty GNUPGHOME specially. Unset it to use "
                   "~/.gnupg, or set it to the absolute path of your keyring.");
  }

  const char *home = std::getenv("HOME");
  const fs::path default_home =
      home != nullptr && *home != '\0' ? fs::path(home) : options.home;
  const fs::path gnupg = configured ? fs::path(raw) : default_home / ".gnupg";
  if (configured && gnupg.is_relative()) {
    report.warning("GNUPGHOME is not an absolute path",
                   "GnuPG resolves relative paths from the current directory. "
                   "Use an absolute path so CLI child processes find the same "
                   "keyring.");
  }

  struct stat info{};
  if (::stat(gnupg.c_str(), &info) != 0) {
    if (errno == ENOENT) {
      report.warning("GnuPG home " + gnupg.string() + " is missing",
                     "Decrypting credentials needs a keyring with your private "
                     "key. Import or create the key first.");
    } else {
      report.error("cannot inspect GnuPG home " + gnupg.string(),
                   std::strerror(errno));
    }
    return;
  }
  if (!S_ISDIR(info.st_mode)) {
    report.error("GnuPG home " + gnupg.string() + " is not a directory");
    return;
  }
  if (info.st_uid != options.uid) {
    report.error("GnuPG home " + gnupg.string() + " is not owned by you");
    return;
  }
  if ((info.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
    report.warning("GnuPG home " + gnupg.string() +
                       " is accessible by group or others",
                   "Set the directory permissions to 0700 (owner only).");
  } else {
    report.ok("GnuPG home " + gnupg.string() + " is private");
  }

  const auto check_keyring = [&](std::string_view kind,
                                 std::initializer_list<const char *> paths,
                                 const char *advice) {
    std::string inaccessible;
    for (const char *name : paths) {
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
      report.warning("cannot inspect the GnuPG " + std::string(kind) +
                         " keyring",
                     inaccessible);
    } else {
      report.warning("no GnuPG " + std::string(kind) + " keyring found in " +
                         gnupg.string(),
                     advice);
    }
  };
  check_keyring("public",
                {"pubring.kbx", "pubring.gpg", "public-keys.d/pubring.db"},
                "Import the public key the credentials were encrypted for.");
  check_keyring("secret", {"private-keys-v1.d", "secring.gpg"},
                "Without your private key the helper cannot decrypt the "
                "credential files.");
}

void check_display(Report &report) {
  const char *display = std::getenv("DISPLAY");
  const char *wayland = std::getenv("WAYLAND_DISPLAY");
  const bool have_display = (display != nullptr && *display != '\0') ||
                            (wayland != nullptr && *wayland != '\0');
  if (!have_display) {
    report.warning("no graphical display detected",
                   "The passphrase dialogs use X11/OpenGL. Run the helper from "
                   "a desktop session, or set DISPLAY to the X server (for "
                   "example, ssh -X).");
  } else {
    report.ok("a graphical display is available");
  }
}

void check_self(Report &report) {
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

void check_environment(Report &report, const DoctorOptions &options) {
  report.section("your environment");
  report.info(std::string(PROJECT_NAME) + " " + PROJECT_VERSION);
  check_home(report, options);
  check_xdg_config(report, options);
  check_gnupg_home(report, options);
  check_display(report);
  check_self(report);
}

void check_gpg(Report &report) {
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

void check_git(Report &report) {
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

void check_ssh(Report &report) {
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

struct CliInspection {
  std::set<fs::path> trusted;
  std::vector<std::string> rejected;
  std::vector<std::string> inaccessible;
};

CliInspection inspect_cli(const CliVerifier::Options &options) {
  CliInspection inspection;
  TrustPolicy policy{options.install_owners};
  for (const auto &candidate : options.candidates) {
    std::error_code ec;
    const auto presence = file_presence(candidate, ec);
    if (presence == Presence::absent) {
      continue;
    }
    if (presence == Presence::inaccessible) {
      inspection.inaccessible.push_back(candidate.string() + ": " +
                                        ec.message());
      continue;
    }
    const auto trusted = CliVerifier::trusted_installation(
        candidate, policy, options.required_name);
    if (trusted) {
      inspection.trusted.insert(*trusted);
    } else {
      inspection.rejected.push_back(candidate.string());
    }
  }
  return inspection;
}

std::string candidate_list(const CliVerifier::Options &options) {
  std::string list;
  for (const auto &candidate : options.candidates) {
    if (!list.empty()) {
      list += '\n';
    }
    list += "  - " + candidate.string();
  }
  return list;
}

void check_cli(Report &report, std::string_view name,
               const CliVerifier::Options &options, std::string_view docs) {
  const CliInspection inspection = inspect_cli(options);
  for (const auto &inaccessible : inspection.inaccessible) {
    report.warning(std::string(name) + " installation location is inaccessible",
                   inaccessible);
  }
  if (!inspection.trusted.empty()) {
    for (const auto &trusted : inspection.trusted) {
      report.ok(std::string(name) +
                " installation is trusted: " + trusted.string());
    }
    return;
  }

  std::string explanation;
  if (!inspection.rejected.empty()) {
    explanation = "These locations were found but failed the trust check:\n";
    for (const auto &rejected : inspection.rejected) {
      explanation += "  - " + rejected + "\n";
    }
    explanation +=
        "The CLI must be owned by root or the methuselah service account, "
        "through paths with the same ownership and no group or other write "
        "access.\n";
  } else if (inspection.inaccessible.empty()) {
    explanation = "No supported installation was found. Expected one of:\n" +
                  candidate_list(options) + "\n";
  }
  report.error(std::string(name) + " installation is not usable",
               explanation + "See " + std::string(docs) + ".");
}

void check_pin(Report &report, const CliVerifier::Options &options,
               std::string_view cli, const TrustPolicy &policy) {
  const auto &pin = options.pin_file;
  const TrustedFileContent content =
      Security::read_trusted_file(pin, kMaxPolicyBytes, policy);
  if (content.status == TrustedFileContent::Status::absent) {
    report.warning(std::string(cli) + " is not pinned",
                   "The pin is optional but recommended. Without it, an "
                   "account that can replace the CLI can make it request and "
                   "use your credentials. See the setup guide for the pin "
                   "command.");
    return;
  }
  if (content.status != TrustedFileContent::Status::ok) {
    report.error("the " + std::string(cli) + " pin file " + pin.string() +
                     " is unusable",
                 std::string(status_text(content.status)) + ".");
    return;
  }

  const auto pins = AwsCliVerifier::parse_pin_file(content.data);
  if (!pins) {
    report.error("the " + std::string(cli) + " pin file " + pin.string() +
                     " is malformed",
                 "Use sha256sum format: one 64-digit hex digest per line, with "
                 "optional comments.");
    return;
  }

  report.ok("the " + std::string(cli) + " pin file lists " +
            std::to_string(pins->size()) + " digest" +
            (pins->size() == 1 ? "" : "s"));
  // The runtime can match any trusted installation to the running image.
  for (const auto &candidate : inspect_cli(options).trusted) {
    const UniqueFd fd(::open(candidate.c_str(),
                             O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat info{};
    const auto digest =
        fd.allocated() && ::fstat(fd.get(), &info) == 0 && S_ISREG(info.st_mode)
            ? AwsCliVerifier::sha256_hex(fd.get())
            : std::nullopt;
    if (!digest) {
      report.error("cannot hash the " + std::string(cli) + " executable " +
                   candidate.string());
    } else if (std::find(pins->begin(), pins->end(), *digest) == pins->end()) {
      report.error("the " + std::string(cli) + " executable " +
                   candidate.string() + " does not match any pinned digest");
    } else {
      report.ok("the " + std::string(cli) + " executable " +
                candidate.string() + " matches a pinned digest");
    }
  }
}

template <typename Parse>
void check_signers(Report &report, const fs::path &file, std::string_view cli,
                   Parse parse, const TrustPolicy &policy) {
  const TrustedFileContent content =
      Security::read_trusted_file(file, kMaxPolicyBytes, policy);
  if (content.status == TrustedFileContent::Status::absent) {
    report.info(std::string(cli) + " signature policy is absent",
                "Encrypted files are not required to be signed. Signing is "
                "optional, but it prevents a replaced file from supplying "
                "credentials of its author's choosing.");
    return;
  }
  if (content.status != TrustedFileContent::Status::ok) {
    report.error("the " + std::string(cli) + " signer policy " + file.string() +
                     " is unusable",
                 std::string(status_text(content.status)) + ".");
    return;
  }

  const auto entries = parse(content.data);
  if (!entries) {
    report.error("the " + std::string(cli) + " signer policy " + file.string() +
                     " is malformed",
                 "Each line must be '<name> <40 or 64 hex digit "
                 "fingerprint>'.");
  } else {
    report.ok("the " + std::string(cli) + " signer policy lists " +
              std::to_string(entries->size()) + " key" +
              (entries->size() == 1 ? "" : "s"));
  }
}

void check_ptrace(Report &report) {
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
                   "The root-owned /etc/methuselah/allow-weak-ptrace lets the "
                   "AWS and Docker helpers skip the Yama ptrace_scope 2 check. "
                   "Any same-user process can then attach to the CLI and "
                   "defeat the caller checks. Remove the waiver if possible. "
                   "See docs/ptrace.md.");
    return;
  }

  const auto text = read_small_file(kPtraceScope, 64);
  if (!text) {
    std::string explanation =
        "The AWS and Docker helpers require "
        "/proc/sys/kernel/yama/ptrace_scope to be readable and set to 2 or 3. "
        "See docs/ptrace.md.";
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
                 "waiver /etc/methuselah/allow-weak-ptrace and accept that "
                 "same-user processes can defeat the caller checks. See "
                 "docs/ptrace.md.");
    return;
  }
  report.error("Yama ptrace_scope is " + std::to_string(*scope) +
                   " and the ptrace waiver is not trusted",
               "The AWS and Docker helpers fail closed. Make "
               "/etc/methuselah/allow-weak-ptrace a root-owned regular file "
               "that is not writable by group or others, or set "
               "kernel.yama.ptrace_scope=2.");
}

void check_etc_directory(Report &report) {
  std::error_code ec;
  switch (file_presence(kEtcDirectory, ec)) {
  case Presence::absent:
    return;
  case Presence::inaccessible:
    report.error("cannot inspect policy directory " +
                     std::string(kEtcDirectory),
                 ec.message());
    return;
  case Presence::present:
    break;
  }
  if (Security::trusted_directory(kEtcDirectory)) {
    report.ok("policy directory " + std::string(kEtcDirectory) + " is trusted");
  } else {
    report.error("policy directory " + std::string(kEtcDirectory) +
                     " is not trusted",
                 "Make /etc/methuselah owned by root and not writable by "
                 "group or others. Pins and signer policies fail closed when "
                 "the directory is not trusted.");
  }
}

void check_waiver(Report &report, const fs::path &file,
                  std::string_view description, const TrustPolicy &policy) {
  std::error_code ec;
  if (file.empty()) {
    return;
  }
  switch (file_presence(file, ec)) {
  case Presence::absent:
    return;
  case Presence::inaccessible:
    report.error("cannot inspect the " + std::string(description) + " waiver",
                 file.string() + ": " + ec.message());
    return;
  case Presence::present:
    break;
  }
  if (Security::trusted_file(file, policy)) {
    report.warning(std::string(description) + " waiver is active",
                   "The helper accepts the condition this waiver covers. "
                   "Review whether you still need it.");
  } else {
    report.warning(std::string(description) +
                       " waiver exists but is not trusted",
                   "The helper ignores it. If you meant to allow this "
                   "condition, make the waiver a root-owned regular file that "
                   "is not writable by group or others; otherwise remove it.");
  }
}

void check_docker_entrypoint(Report &report) {
  const auto entry = find_in_path("docker-credential-methuselah");
  if (!entry) {
    report.error("docker-credential-methuselah is not in PATH",
                 "The Docker CLI invokes the helper by that name. Install a "
                 "symlink or copy of Methuselah as "
                 "docker-credential-methuselah. See docs/docker.md.");
    return;
  }
  const auto self = current_executable();
  if (self && same_executable(*entry, *self)) {
    report.ok("docker-credential-methuselah resolves to this executable");
  } else {
    report.warning("docker-credential-methuselah resolves to another "
                   "executable",
                   "Found " + entry->string() +
                       ". The Docker CLI will run that program instead of "
                       "this Methuselah binary.");
  }
}

void check_prerequisites(Report &report, const ConfigurationReport &config) {
  report.section("for prerequisites");
  check_gpg(report);
  if (config.uses_git) {
    check_git(report);
  }
  check_ssh(report);
  if (config.uses_aws) {
    check_cli(report, "AWS CLI v2", AwsCliVerifier::default_options(),
              "docs/aws.md");
  }
  if (config.uses_docker) {
    check_cli(report, "Docker CLI", DockerCliVerifier::default_options(),
              "docs/docker.md");
    check_docker_entrypoint(report);
  }
}

void check_caller_policies(Report &report, const fs::path &waiver,
                           const std::vector<DoctorCliPolicy> &policies,
                           const TrustPolicy &trust) {
  check_waiver(report, waiver, "anonymous executable memory", trust);
  for (const auto &policy : policies) {
    if (policy.cli == DoctorCli::aws) {
      check_pin(report, policy.options, "AWS CLI", trust);
      check_signers(report, policy.signer_file, "AWS", &AwsSigners::parse,
                    trust);
    } else {
      check_pin(report, policy.options, "Docker CLI", trust);
      check_signers(report, policy.signer_file, "Docker", &DockerSigners::parse,
                    trust);
    }
  }
}

void check_caller_verification(Report &report,
                               const ConfigurationReport &config) {
  if (!config.uses_aws && !config.uses_docker) {
    return;
  }
  report.section("caller verification");
  check_ptrace(report);
  check_etc_directory(report);
  std::vector<DoctorCliPolicy> policies;
  if (config.uses_aws) {
    policies.push_back({DoctorCli::aws, AwsCliVerifier::default_options(),
                        AwsSigners::default_file()});
  }
  if (config.uses_docker) {
    policies.push_back({DoctorCli::docker, DockerCliVerifier::default_options(),
                        DockerSigners::default_file()});
  }
  check_caller_policies(report, kAnonymousExecWaiver, policies, TrustPolicy{});
}

} // namespace

int run_doctor_cli_checks(std::ostream &out, const fs::path &waiver,
                          const std::vector<DoctorCliPolicy> &policies,
                          const TrustPolicy &trust) {
  Report report(out, false);
  for (const auto &policy : policies) {
    if (policy.cli == DoctorCli::aws) {
      check_cli(report, "AWS CLI v2", policy.options, "docs/aws.md");
    } else {
      check_cli(report, "Docker CLI", policy.options, "docs/docker.md");
    }
  }
  check_caller_policies(report, waiver, policies, trust);
  return report.finish();
}

std::vector<DoctorFinding> diagnose_credential_file(const fs::path &path,
                                                    std::string_view section,
                                                    uid_t uid,
                                                    bool reject_symlink) {
  std::vector<DoctorFinding> findings;
  const std::string prefix =
      "[" + std::string(section) + "] gpgfile " + path.string();

  struct stat info{};
  if (::lstat(path.c_str(), &info) != 0) {
    if (errno == ENOENT) {
      findings.push_back(
          {DoctorLevel::error, prefix + " does not exist",
           "Create and encrypt the credential file, or correct the path in "
           "~/.config/methuselah.conf."});
    } else {
      findings.push_back({DoctorLevel::error, "cannot inspect " + prefix,
                          std::strerror(errno)});
    }
    return findings;
  }
  const bool is_symlink = S_ISLNK(info.st_mode);
  if (is_symlink) {
    if (reject_symlink) {
      findings.push_back(
          {DoctorLevel::error, prefix + " is a symlink",
           "The AWS and Docker helpers open the final path component with "
           "O_NOFOLLOW. Point gpgfile at the encrypted file itself instead of "
           "a link."});
      return findings;
    }
    // Git canonicalizes the path before opening it, so a final symlink is
    // accepted there. Inspect the target with the same rules.
    if (::stat(path.c_str(), &info) != 0) {
      findings.push_back({DoctorLevel::error,
                          "cannot inspect the target of " + prefix,
                          std::strerror(errno)});
      return findings;
    }
  }
  if (!S_ISREG(info.st_mode)) {
    findings.push_back({DoctorLevel::error, prefix + " is not a regular file",
                        "The helper only reads a regular encrypted file."});
    return findings;
  }
  if (info.st_uid != uid) {
    findings.push_back(
        {DoctorLevel::error, prefix + " is not owned by you",
         "The helper refuses a file owned by another account. Change the "
         "owner to your account."});
    return findings;
  }
  if ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    findings.push_back(
        {DoctorLevel::error, prefix + " is writable by group or others",
         "Another account could replace the encrypted credentials. Set the "
         "file permissions to 0600 (owner read and write only)."});
    return findings;
  }
  if (::access(path.c_str(), R_OK) != 0) {
    findings.push_back({DoctorLevel::error, prefix + " is not readable",
                        std::strerror(errno)});
    return findings;
  }
  if (info.st_size == 0) {
    findings.push_back(
        {DoctorLevel::warning, prefix + " is empty",
         "There is nothing to decrypt. Encrypt the credential file again."});
    return findings;
  }
  findings.push_back({DoctorLevel::ok,
                      prefix + (is_symlink ? " is a symlink to a readable file"
                                           : " is readable"),
                      {}});
  return findings;
}

ConfigurationReport diagnose_configuration(const DoctorOptions &options) {
  ConfigurationReport report;

  {
    const fs::path obsolete = options.home / ".config" / "pinentry.methuselah";
    std::error_code ec;
    if (fs::exists(obsolete, ec) && !ec) {
      add(report, DoctorLevel::warning,
          "found obsolete configuration " + obsolete.string(),
          "Methuselah reads only ~/.config/methuselah.conf. Move any settings "
          "from the old pinentry configuration to the new file.");
    }
  }

  struct stat info{};
  if (::stat(options.config_path.c_str(), &info) != 0) {
    if (errno == ENOENT) {
      add(report, DoctorLevel::warning,
          "configuration file " + options.config_path.string() + " is missing",
          "The Git, AWS and Docker macros need it. Create "
          "~/.config/methuselah.conf with one [host] section per credential "
          "file. Methuselah does not read XDG_CONFIG_HOME.");
    } else {
      add(report, DoctorLevel::error,
          "cannot inspect configuration file " + options.config_path.string(),
          std::strerror(errno));
    }
    return report;
  }
  report.present = true;

  if (!S_ISREG(info.st_mode)) {
    add(report, DoctorLevel::error,
        "configuration file " + options.config_path.string() +
            " is not a regular file");
    return report;
  }
  if (info.st_uid != options.uid) {
    add(report, DoctorLevel::error,
        "configuration file " + options.config_path.string() +
            " is not owned by you",
        "The helper reads configuration as your account. Change the owner "
        "back to yourself.");
  }
  if ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    add(report, DoctorLevel::error,
        "configuration file " + options.config_path.string() +
            " is writable by group or others",
        "Another account could redirect the helper to different credential "
        "files. Remove group and other write permission.");
  }
  if (info.st_size == 0) {
    add(report, DoctorLevel::warning,
        "configuration file " + options.config_path.string() + " is empty",
        "It has no host sections, so the Git, AWS and Docker macros cannot "
        "find a credential file.");
    return report;
  }

  Config config;
  try {
    config = Config::load(options.config_path);
  } catch (const ConfigValueError &ex) {
    add(report, DoctorLevel::error,
        "configuration file " + options.config_path.string() +
            " cannot be parsed",
        ex.what());
    return report;
  } catch (const std::exception &) {
    add(report, DoctorLevel::error,
        "configuration file " + options.config_path.string() +
            " cannot be parsed",
        "Check that the file is readable and uses valid INI syntax.");
    return report;
  }
  for (const auto &[section, key] : config.ignored_keys()) {
    add(report, DoctorLevel::warning,
        "unknown key '" + key + "' in [" + section + "]",
        strutil::ascii_iequals(section, "ui")
            ? "The [ui] section accepts fps, project_tag and theme. "
              "Unknown keys are ignored."
            : "Host sections accept only gpgfile. The key is ignored.");
  }
  report.parsed = true;
  add(report, DoctorLevel::ok,
      "configuration file " + options.config_path.string() +
          " parsed successfully");

  std::set<std::string> seen_sections;
  std::set<std::pair<std::string, bool>> inspected;
  for (const auto &entry : config.entries()) {
    if (!seen_sections.insert(strutil::ascii_lower(entry.section)).second) {
      continue;
    }
    const SectionKind kind = section_kind(entry.section);
    if (kind == SectionKind::aws) {
      report.uses_aws = true;
      if (!AwsSigners::valid_profile_name(entry.section.substr(4))) {
        add(report, DoctorLevel::warning,
            "[" + entry.section + "] is not a valid AWS profile section",
            "The profile name must be 1 to 64 characters from letters, "
            "digits, '_', '-', '.' or '@'.");
      }
    } else if (kind == SectionKind::docker) {
      report.uses_docker = true;
    } else {
      report.uses_git = true;
    }

    if (entry.gpg_file.empty()) {
      add(report, DoctorLevel::error, "[" + entry.section + "] has no gpgfile",
          "Add a gpgfile= line with the path to the encrypted credentials.");
      continue;
    }

    fs::path resolved;
    try {
      resolved = resolve_path(entry.gpg_file, false);
    } catch (const std::exception &ex) {
      add(report, DoctorLevel::error,
          "cannot resolve [" + entry.section + "] gpgfile " + entry.gpg_file,
          ex.what());
      continue;
    }
    if (has_unsupported_tilde(entry.gpg_file)) {
      add(report, DoctorLevel::warning,
          "[" + entry.section + "] gpgfile uses an unsupported ~user path",
          "Methuselah expands only ~/ and $HOME. Use an absolute path or a "
          "path under your own home.");
    } else if (fs::path(entry.gpg_file).is_relative() &&
               !is_home_anchored(entry.gpg_file)) {
      add(report, DoctorLevel::warning,
          "[" + entry.section + "] gpgfile is a relative path",
          "The helper resolves it from the caller's working directory, which "
          "differs between Git, AWS and Docker. Use an absolute path.");
    }
    if (has_unexpanded_variable(resolved.string())) {
      add(report, DoctorLevel::warning,
          "[" + entry.section + "] gpgfile contains an unexpanded variable",
          "Methuselah expands only $HOME and ${HOME}. Use an absolute path "
          "for other variables.");
    }
    const bool reject_symlink = kind != SectionKind::git;
    if (inspected.insert({resolved.string(), reject_symlink}).second) {
      const auto findings = diagnose_credential_file(
          resolved, entry.section, options.uid, reject_symlink);
      report.findings.insert(report.findings.end(), findings.begin(),
                             findings.end());
    }
  }

  if (config.entries().empty()) {
    add(report, DoctorLevel::info, "configuration has no host sections",
        "Only [ui] settings are present. Git, AWS and Docker need a host "
        "section with a gpgfile.");
  }

  return report;
}

int run_doctor(std::ostream &out, DoctorColorMode color) {
  Report report(out, should_colorize(out, color));
  report.header();

  std::filesystem::path home;
  try {
    home = home_path();
  } catch (const std::exception &ex) {
    report.section("your environment");
    report.error("cannot determine the home directory", ex.what());
    return report.finish();
  }

  const DoctorOptions options{home, home / ".config" / "methuselah.conf",
                              ::getuid()};
  const ConfigurationReport config = diagnose_configuration(options);

  check_environment(report, options);
  report.section("your configuration");
  report.add(config.findings);
  check_prerequisites(report, config);
  check_caller_verification(report, config);

  return report.finish();
}

} // namespace methuselah
