#include "config.h"

#include "methuselah/docker_cli_verifier.hpp"

#include "methuselah/text_util.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <sys/stat.h>

namespace methuselah {
namespace {

constexpr const char *kServiceDocker = "/opt/methuselah/docker/docker";
constexpr const char *kLocalDocker = "/usr/local/bin/docker";
constexpr const char *kSystemDocker = "/usr/bin/docker";

using strutil::ascii_iequals;

// Exact names (or "NAME*" prefixes) that must not be present in the Docker
// CLI's start-up environment. Each either injects code into the process or
// lets the caller steer where, or over which trust store, credentials are
// sent.
constexpr auto kForbiddenEnvironment = std::to_array<std::string_view>(
    {"LD_*",          // loader injection: LD_PRELOAD, LD_LIBRARY_PATH, ...
     "MALLOC_*",      // allocator hooks
     "GCONV_PATH",    // iconv module loading
     "LOCPATH",       // locale loading
     "NLSPATH",       // catalogue loading
     "HOSTALIASES",   // resolver redirection
     "GODEBUG",       // Go runtime TLS and resolver switches
     "SSL_CERT_FILE", // replaces the TLS trust store
     "SSL_CERT_DIR",
     "REQUESTS_CA_BUNDLE",
     "CURL_CA_BUNDLE",
     "OPENSSL_*",      // OPENSSL_CONF/MODULES/ENGINES load code or swap trust
     "SSLKEYLOGFILE",  // writes TLS session secrets to disk
     "DOCKER_CONFIG",  // swaps in a different Docker config file
     "DOCKER_HOST",    // redirects the daemon connection
     "DOCKER_CONTEXT", // selects another daemon and TLS material
     "DOCKER_TLS",     // enables TLS for the daemon connection
     "DOCKER_TLS_VERIFY",
     "DOCKER_CERT_PATH",
     "DOCKER_AUTH_CONFIG",
     "DOCKER_CUSTOM_HEADERS",
     "DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND"});

// The Docker CLI's DOCKER_* namespace is deny-by-default. These are the only
// settings that cannot move credentials or load anything.
constexpr auto kAllowedDockerEnvironment = std::to_array<std::string_view>(
    {"DOCKER_API_VERSION", "DOCKER_BUILDKIT", "DOCKER_CLI_EXPERIMENTAL",
     "DOCKER_CLI_HINTS", "DOCKER_CONTENT_TRUST", "DOCKER_DEFAULT_PLATFORM",
     "DOCKER_HIDE_LEGACY_COMMANDS", "DOCKER_SCAN_SUGGEST",
     "DOCKER_STACK_ORCHESTRATOR"});

// Global options that redirect the daemon, swap the config, or weaken TLS.
constexpr auto kForbiddenOptions = std::to_array<std::string_view>(
    {"--config", "--context", "--host", "--tls", "--tlsverify", "--tlscacert",
     "--tlscert", "--tlskey", "--debug"});
// The wording of Docker CLI verdicts. Every entry is a string literal.
constexpr CliProfile kDockerProfile{
    .trace_name = "docker",
    .no_parent = {std::errc::io_error, "no Docker CLI parent process"},
    .no_installation = {std::errc::io_error,
                        "no trusted Docker CLI installation found"},
    .not_trusted_cli = {std::errc::permission_denied,
                        "caller is not a trusted Docker CLI"},
    .pin_file = {.cannot_inspect = {std::errc::io_error,
                                    "cannot inspect Docker CLI pin file"},
                 .untrusted = {std::errc::io_error,
                               "Docker CLI pin file is not root-owned"},
                 .cannot_open = {std::errc::io_error,
                                 "cannot open Docker CLI pin file"},
                 .cannot_read = {std::errc::io_error,
                                 "cannot read Docker CLI pin file"},
                 .too_large = {std::errc::io_error,
                               "Docker CLI pin file is too large"}},
    .pin_invalid = {std::errc::io_error,
                    "Docker CLI pin file is empty or invalid"},
    .pin_mismatch = {std::errc::permission_denied,
                     "Docker CLI does not match its pinned SHA-256 (modified "
                     "or upgraded without refreshing the pin)"},
    .argument_not_allowed = {std::errc::permission_denied,
                             "Docker CLI argument not allowed"},
    .environment_not_allowed = {std::errc::permission_denied,
                                "Docker CLI environment variable not allowed"},
    .ptrace_unavailable = {std::errc::permission_denied,
                           "Yama ptrace_scope is unavailable (see "
                           "docs/docker.md)"},
    .ptrace_unreadable = {std::errc::permission_denied,
                          "Yama ptrace_scope is unreadable (see "
                          "docs/docker.md)"},
    .ptrace_too_low = {std::errc::permission_denied,
                       "Yama ptrace_scope is too low: a same-user parent "
                       "could attach to the Docker CLI (see docs/docker.md)"},
    .writable_executable_file = {std::errc::permission_denied,
                                 "Docker CLI has a writable executable file "
                                 "mapping"},
    .writable_executable_memory = {std::errc::permission_denied,
                                   "Docker CLI has writable executable memory "
                                   "(see docs/docker.md)"},
    .anonymous_executable_memory = {std::errc::permission_denied,
                                    "Docker CLI has anonymous executable "
                                    "memory (see docs/docker.md)"},
    .untrusted_code = {std::errc::permission_denied,
                       "Docker CLI has untrusted code mapped"},
    .stdout_not_pipe = {std::errc::permission_denied,
                        "stdout must be a pipe from the Docker CLI"},
    .stdout_not_read_by_cli = {std::errc::permission_denied,
                               "stdout is not a pipe read by the Docker CLI"},
};

} // namespace

DockerCliVerifier::Options DockerCliVerifier::default_options() {
  Options options;
  options.candidates = {kServiceDocker, kLocalDocker, kSystemDocker};
  apply_common_defaults(options, "/etc/methuselah/docker-cli.sha256");
  return options;
}

std::optional<std::string>
DockerCliVerifier::forbidden_environment(std::string_view environment) {
  while (!environment.empty()) {
    const auto entry = next_environment_entry(environment);
    const auto equals = entry.find('=');
    const auto name = entry.substr(0, equals);
    if (name.starts_with("DOCKER_") &&
        std::find(kAllowedDockerEnvironment.begin(),
                  kAllowedDockerEnvironment.end(),
                  name) == kAllowedDockerEnvironment.end()) {
      return std::string(name);
    }
    if (std::any_of(
            kForbiddenEnvironment.begin(), kForbiddenEnvironment.end(),
            [name](auto pattern) { return name_matches(name, pattern); })) {
      return std::string(name);
    }
  }
  return std::nullopt;
}

// The Docker CLI parses global options only before the subcommand. Options
// after it belong to the subcommand (or, for `run`/`create`/`exec`, to the
// container) and cannot redirect the daemon or swap its TLS material.
std::optional<std::string>
DockerCliVerifier::forbidden_arguments(const std::vector<std::string> &args) {
  bool after_delimiter = false;
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string_view arg = args[i];
    if (arg == "--") {
      after_delimiter = true;
      continue;
    }
    if (after_delimiter) {
      break; // the next argument is the subcommand
    }
    if (!arg.starts_with("-")) {
      break; // the subcommand; its own flags cannot redirect the daemon
    }
    if (arg.starts_with("--")) {
      const auto equals = arg.find('=');
      const auto name = arg.substr(0, equals);
      if (name == "--log-level") {
        if (equals == std::string_view::npos) {
          ++i; // the level is the next argument
        }
        continue;
      }
      if (std::any_of(kForbiddenOptions.begin(), kForbiddenOptions.end(),
                      [name](auto forbidden) { return name == forbidden; })) {
        return args[i];
      }
      continue;
    }
    // -l consumes the rest of the cluster or the next argument as its value.
    // Reject c, H, or D only if they occur before that value.
    const auto flag = arg.find_first_of("lcHD", 1);
    if (flag != std::string_view::npos) {
      if (arg[flag] != 'l') {
        return args[i];
      }
      if (flag + 1 == arg.size()) {
        ++i;
      }
    }
  }
  return std::nullopt;
}

SecurityVerdict DockerCliVerifier::verify_output_channel(pid_t caller, int fd) {
  return CliVerifier::verify_output_channel(kDockerProfile, caller, fd);
}

const CliProfile &DockerCliVerifier::profile() const noexcept {
  return kDockerProfile;
}

std::optional<std::string> DockerCliVerifier::forbidden_argument(
    const std::vector<std::string> &args) const {
  return forbidden_arguments(args);
}

std::optional<std::string>
DockerCliVerifier::forbidden_environment_entry(std::string_view environment,
                                               const CallerImage &) const {
  return forbidden_environment(environment);
}

// The CLI caches its config before invoking a credential helper, so inspecting
// a writable file now cannot tell us what the CLI loaded at startup. Require
// the home, its `.docker` directory, and config.json to be root controlled.
SecurityVerdict
DockerCliVerifier::verify_home(std::string_view environment) const {
  const auto home = home_from_environment(environment);
  if (!home) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot determine Docker CLI home");
  }

  // Docker joins the config path lexically, before following any symlinks.
  const auto trusted_home = Security::trusted_directory(
      std::filesystem::path(*home).lexically_normal());
  if (!trusted_home) {
    return SecurityVerdict(
        std::errc::permission_denied,
        "Docker CLI home must be root controlled (set HOME, see "
        "docs/docker.md)");
  }

  const auto config_dir = *trusted_home / ".docker";
  struct stat info{};
  if (::lstat(config_dir.c_str(), &info) != 0) {
    if (errno == ENOENT) {
      return SecurityVerdict(std::errc{}, "ok");
    }
    return SecurityVerdict(std::errc::io_error,
                           "cannot inspect Docker CLI config directory");
  }
  const auto trusted_dir = Security::trusted_directory(config_dir);
  if (!trusted_dir) {
    return SecurityVerdict(
        std::errc::io_error,
        "cannot establish trust in Docker CLI config directory");
  }

  const auto config_file = *trusted_dir / "config.json";
  if (::lstat(config_file.c_str(), &info) != 0) {
    if (errno == ENOENT) {
      return SecurityVerdict(std::errc{}, "ok");
    }
    return SecurityVerdict(std::errc::io_error,
                           "cannot inspect Docker CLI config file");
  }
  if (!Security::trusted_file(config_file)) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot establish trust in Docker CLI config file");
  }
  return SecurityVerdict(std::errc{}, "ok");
}

} // namespace methuselah
