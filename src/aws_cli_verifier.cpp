#include "config.h"

#include "methuselah/aws_cli_verifier.hpp"

#include "methuselah/text_util.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

namespace methuselah {
namespace {

constexpr const char *kRootBundle = "/usr/local/aws-cli/v2/current/dist/aws";
constexpr const char *kServiceBundle =
    "/opt/methuselah/aws-cli/v2/current/dist/aws";

using strutil::ascii_iequals;

// Exact names (or "NAME*" prefixes) that must not be present in the AWS CLI's
// start-up environment. Each either injects code into the process or lets
// the caller steer where, or over which trust store, credentials are sent.
constexpr auto kForbiddenEnvironment = std::to_array<std::string_view>(
    {"LD_*",              // loader injection: LD_PRELOAD, LD_LIBRARY_PATH, ...
     "PYTHON*",           // interpreter hooks: PYTHONPATH, PYTHONSTARTUP, ...
     "MALLOC_*",          // allocator hooks
     "GCONV_PATH",        // iconv module loading
     "LOCPATH",           // locale loading
     "NLSPATH",           // catalogue loading
     "HOSTALIASES",       // resolver redirection
     "AWS_ENDPOINT_URL*", // redirects every request, token included
     "AWS_DATA_PATH",     // overrides service models and endpoint defaults
     "AWS_CA_BUNDLE",     // replaces the TLS trust store
     "AWS_CONFIG_FILE",   // swaps in a different profile configuration
     "AWS_SHARED_CREDENTIALS_FILE",
     "AWS_CONTAINER_CREDENTIALS_FULL_URI",
     "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
     "AWS_WEB_IDENTITY_TOKEN_FILE",
     "REQUESTS_CA_BUNDLE",
     "CURL_CA_BUNDLE",
     "SSL_CERT_FILE",
     "SSL_CERT_DIR",
     "OPENSSL_*",       // OPENSSL_CONF/MODULES/ENGINES load code or swap trust
     "SSLKEYLOGFILE"}); // writes TLS session secrets to disk

constexpr std::string_view kAutoPromptEnv = "AWS_CLI_AUTO_PROMPT";

// Every other AWS_* variable can steer endpoints, credentials sources or
// service models, so the AWS CLI's AWS_* namespace is deny-by-default. These
// are the only ones that cannot move credentials or load anything.
// AWS_CLI_AUTO_PROMPT is vetted separately: only "off" gets this far.
constexpr auto kAllowedAwsEnvironment = std::to_array<std::string_view>(
    {"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION",
     "AWS_DEFAULT_OUTPUT", "AWS_PAGER", "AWS_MAX_ATTEMPTS", "AWS_RETRY_MODE",
     "AWS_EC2_METADATA_DISABLED", "AWS_CLI_FILE_ENCODING", kAutoPromptEnv});

// Long options that redirect, weaken, or dump credential handling.
constexpr std::string_view kAutoPromptOption = "--cli-auto-prompt";
constexpr std::string_view kAutoPromptConfig = "cli_auto_prompt";
constexpr auto kForbiddenOptions = std::to_array<std::string_view>(
    {"--endpoint-url", "--ca-bundle", "--no-verify-ssl", "--debug",
     kAutoPromptOption});

// Global options that consume a separate value when written without '='.
// Keep in sync with the AWS CLI v2 global option table.
constexpr auto kGlobalValueOptions = std::to_array<std::string_view>(
    {"--profile", "--region", "--output", "--query", "--color",
     "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format",
     "--cli-error-format"});

// The wording of AWS CLI verdicts. Every entry is a string literal.
constexpr CliProfile kAwsProfile{
    .trace_name = "aws",
    .no_parent = {std::errc::io_error, "no AWS CLI parent process"},
    .no_installation = {std::errc::io_error,
                        "no trusted AWS CLI v2 installation found"},
    .not_trusted_cli = {std::errc::permission_denied,
                        "caller is not a trusted AWS CLI v2"},
    .pin_file =
        {.cannot_inspect = {std::errc::io_error,
                            "cannot inspect AWS CLI pin file"},
         .untrusted = {std::errc::io_error,
                       "AWS CLI pin file is not root-owned"},
         .cannot_open = {std::errc::io_error, "cannot open AWS CLI pin file"},
         .cannot_read = {std::errc::io_error, "cannot read AWS CLI pin file"},
         .too_large = {std::errc::io_error, "AWS CLI pin file is too large"}},
    .pin_invalid = {std::errc::io_error,
                    "AWS CLI pin file is empty or invalid"},
    .pin_mismatch = {std::errc::permission_denied,
                     "AWS CLI does not match its pinned SHA-256 (modified or "
                     "upgraded without refreshing the pin)"},
    .argument_not_allowed = {std::errc::permission_denied,
                             "AWS CLI argument not allowed"},
    .environment_not_allowed = {std::errc::permission_denied,
                                "AWS CLI environment variable not allowed"},
    .ptrace_unavailable = {std::errc::permission_denied,
                           "Yama ptrace_scope is unavailable (see "
                           "docs/aws.md)"},
    .ptrace_unreadable = {std::errc::permission_denied,
                          "Yama ptrace_scope is unreadable (see docs/aws.md)"},
    .ptrace_too_low = {std::errc::permission_denied,
                       "Yama ptrace_scope is too low: a same-user parent "
                       "could attach to the AWS CLI (see docs/aws.md)"},
    .writable_executable_file = {std::errc::permission_denied,
                                 "AWS CLI has a writable executable file "
                                 "mapping"},
    .writable_executable_memory = {std::errc::permission_denied,
                                   "AWS CLI has writable executable memory "
                                   "(see docs/aws.md)"},
    .anonymous_executable_memory = {std::errc::permission_denied,
                                    "AWS CLI has anonymous executable memory "
                                    "(see docs/aws.md)"},
    .untrusted_code = {std::errc::permission_denied,
                       "AWS CLI has untrusted code mapped"},
    .stdout_not_pipe = {std::errc::permission_denied,
                        "stdout must be a pipe from the AWS CLI"},
    .stdout_not_read_by_cli = {std::errc::permission_denied,
                               "stdout is not a pipe read by the AWS CLI"},
};

std::string_view strip_config_indent(std::string_view text) {
  // RawConfigParser uses Python str.strip(), including Unicode whitespace.
  constexpr std::string_view unicode_space[] = {
      "\u0085", "\u00a0", "\u1680", "\u2000", "\u2001", "\u2002", "\u2003",
      "\u2004", "\u2005", "\u2006", "\u2007", "\u2008", "\u2009", "\u200a",
      "\u2028", "\u2029", "\u202f", "\u205f", "\u3000"};
  while (!text.empty()) {
    if (std::string_view(" \t\f\v\x1c\x1d\x1e\x1f").find(text.front()) !=
        std::string_view::npos) {
      text.remove_prefix(1);
      continue;
    }
    const auto space =
        std::find_if(std::begin(unicode_space), std::end(unicode_space),
                     [text](auto prefix) { return text.starts_with(prefix); });
    if (space == std::end(unicode_space)) {
      break;
    }
    text.remove_prefix(space->size());
  }
  return text;
}

// Scans one file of the CLI's config directory, if it exists.
SecurityVerdict scan_config_file(const std::filesystem::path &path,
                                 bool check_plugins) {
  struct stat info{};
  if (::lstat(path.c_str(), &info) != 0) {
    if (errno == ENOENT) {
      return SecurityVerdict(std::errc{}, "ok");
    }
    return SecurityVerdict(std::errc::io_error,
                           "cannot inspect AWS CLI config file");
  }
  const auto trusted_path = Security::trusted_file(path);
  if (!trusted_path) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot establish trust in AWS CLI config file");
  }
  std::ifstream stream(*trusted_path);
  return AwsCliVerifier::scan_cli_config(stream, check_plugins);
}

// RawConfigParser matches "[plugins]" from the start of the trimmed line
// through the last closing bracket. It accepts trailing text after that
// bracket.
bool is_plugins_header(std::string_view text) {
  constexpr std::string_view header = "[plugins]";
  return text.starts_with(header) && text.rfind(']') == header.size() - 1;
}

// RawConfigParser lowercases option names and accepts both separators. True
// when `text` assigns anything other than an explicit "off" to auto-prompt.
bool enables_auto_prompt(std::string_view text) {
  if (text.size() < kAutoPromptConfig.size() ||
      !ascii_iequals(text.substr(0, kAutoPromptConfig.size()),
                     kAutoPromptConfig)) {
    return false;
  }
  const auto assignment =
      strip_config_indent(text.substr(kAutoPromptConfig.size()));
  if (assignment.empty() ||
      (assignment.front() != '=' && assignment.front() != ':')) {
    return false;
  }
  const auto value = strip_config_indent(assignment.substr(1));
  // Allow an explicit off. A continued value cannot turn off into on.
  return !ascii_iequals(value.substr(0, 3), "off") ||
         !strip_config_indent(value.substr(3)).empty();
}

} // namespace

SecurityVerdict AwsCliVerifier::scan_cli_config(std::istream &stream,
                                                bool check_plugins) {
  for (std::string line; std::getline(stream, line);) {
    // Python opens the config in universal newline mode.
    std::string_view remaining(line);
    while (!remaining.empty()) {
      const auto cr = remaining.find('\r');
      const auto text = strip_config_indent(remaining.substr(0, cr));
      remaining = cr == std::string_view::npos ? std::string_view{}
                                               : remaining.substr(cr + 1);
      if (check_plugins && is_plugins_header(text)) {
        return SecurityVerdict(std::errc::permission_denied,
                               "AWS CLI plugin configuration is not allowed");
      }
      // Check every profile, including inherited settings in [DEFAULT].
      if (enables_auto_prompt(text)) {
        return SecurityVerdict(
            std::errc::permission_denied,
            "AWS CLI auto-prompt configuration is not allowed");
      }
    }
  }
  if (stream.bad() || !stream.eof()) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot read AWS CLI config file");
  }
  return SecurityVerdict(std::errc{}, "ok");
}

AwsCliVerifier::Options AwsCliVerifier::default_options() {
  Options options;
  options.candidates = {
      kServiceBundle,
      kRootBundle,
      "/usr/local/bin/aws",
      "/usr/bin/aws",
  };
  apply_common_defaults(options, "/etc/methuselah/aws-cli.sha256");
  return options;
}

std::optional<std::string>
AwsCliVerifier::forbidden_environment(std::string_view environment,
                                      std::string_view bundle_library_path) {
  bool seen_library_path = false;
  while (!environment.empty()) {
    const auto entry = next_environment_entry(environment);
    const auto equals = entry.find('=');
    const auto name = entry.substr(0, equals);
    if (name == kAutoPromptEnv &&
        (equals == std::string_view::npos ||
         !ascii_iequals(entry.substr(equals + 1), "off"))) {
      return std::string(name);
    }
    if (name == "LD_LIBRARY_PATH" && equals != std::string_view::npos &&
        !seen_library_path && !bundle_library_path.empty() &&
        bundle_library_path.find_first_of(":;$") == std::string_view::npos &&
        entry.substr(equals + 1) == bundle_library_path) {
      // PyInstaller prepends the bundle directory to any inherited value and
      // preserves the original in LD_LIBRARY_PATH_ORIG, which stays forbidden.
      seen_library_path = true;
      continue;
    }
    if (name.starts_with("AWS_") &&
        std::find(kAllowedAwsEnvironment.begin(), kAllowedAwsEnvironment.end(),
                  name) == kAllowedAwsEnvironment.end()) {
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

std::optional<std::string>
AwsCliVerifier::forbidden_arguments(const std::vector<std::string> &args) {
  bool after_delimiter = false;
  bool value_expected = false;
  std::string_view command;
  bool have_subcommand = false;
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string_view arg = args[i];
    // The entry point checks for the exact auto-prompt flag before parsing,
    // even after a delimiter. It can replace the command in argv.
    if (arg == kAutoPromptOption) {
      return args[i];
    }
    if (arg == "--") {
      after_delimiter = true;
      value_expected = false;
      continue;
    }
    if (!after_delimiter && arg.starts_with("--")) {
      const auto equals = arg.find('=');
      const auto name = arg.substr(0, equals);
      // argparse accepts unambiguous prefixes such as "--endpoint".
      if (name.size() >= 3 &&
          std::any_of(
              kForbiddenOptions.begin(), kForbiddenOptions.end(),
              [name](auto forbidden) { return forbidden.starts_with(name); })) {
        return args[i];
      }
      value_expected =
          equals == std::string_view::npos &&
          std::any_of(kGlobalValueOptions.begin(), kGlobalValueOptions.end(),
                      [name](auto option) { return option.starts_with(name); });
      continue;
    }
    if (value_expected) {
      value_expected = false;
      continue;
    }
    if (arg.starts_with("-")) {
      continue;
    }
    // Each parser can consume a delimiter before its command name. Resolve
    // those names before treating tokens past a delimiter as positional data.
    if (arg == "export-credentials" &&
        (!after_delimiter || (command == "configure" && !have_subcommand))) {
      return args[i];
    }
    if (command.empty()) {
      command = arg;
    } else {
      have_subcommand = true;
    }
  }
  return std::nullopt;
}

SecurityVerdict AwsCliVerifier::verify_output_channel(pid_t caller, int fd) {
  return CliVerifier::verify_output_channel(kAwsProfile, caller, fd);
}

const CliProfile &AwsCliVerifier::profile() const noexcept {
  return kAwsProfile;
}

std::optional<std::string>
AwsCliVerifier::forbidden_argument(const std::vector<std::string> &args) const {
  return forbidden_arguments(args);
}

std::optional<std::string>
AwsCliVerifier::forbidden_environment_entry(std::string_view environment,
                                            const CallerImage &caller) const {
  return forbidden_environment(environment, caller.launcher_library_path);
}

void AwsCliVerifier::installation_matched(
    const std::filesystem::path &candidate,
    const std::filesystem::path &trusted, CallerImage &caller) const {
  const bool official_bundle =
      candidate == std::filesystem::path(kServiceBundle) ||
      candidate == std::filesystem::path(kRootBundle);
  // The official Linux onedir bundle uses contents_directory='.'; its
  // bootloader sets LD_LIBRARY_PATH to the actual executable directory.
  if (official_bundle && trusted == caller.link_target) {
    caller.launcher_library_path = trusted.parent_path().string();
  }
}

SecurityVerdict
AwsCliVerifier::verify_home(std::string_view environment) const {
  const auto home = home_from_environment(environment);
  if (!home) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot determine AWS CLI home");
  }

  // The CLI caches full_config before invoking credential_process. Inspecting
  // a writable file now cannot tell us what the CLI loaded at startup.
  const auto trusted_home =
      Security::trusted_directory(std::filesystem::path(*home));
  if (!trusted_home) {
    return SecurityVerdict(
        std::errc::permission_denied,
        "AWS CLI home must be root controlled (set HOME, see docs/aws.md)");
  }
  const auto config_dir = *trusted_home / ".aws";
  struct stat info{};
  if (::lstat(config_dir.c_str(), &info) != 0) {
    if (errno == ENOENT) {
      return SecurityVerdict(std::errc{}, "ok");
    }
    return SecurityVerdict(std::errc::io_error,
                           "cannot inspect AWS CLI config directory");
  }
  const auto trusted_dir = Security::trusted_directory(config_dir);
  if (!trusted_dir) {
    return SecurityVerdict(
        std::errc::io_error,
        "cannot establish trust in AWS CLI config directory");
  }
  // Both files feed the scoped profile used to resolve auto-prompt. Only
  // config can supply a top-level plugins section.
  for (const auto *name : {"config", "credentials"}) {
    const auto result = scan_config_file(*trusted_dir / name,
                                         std::string_view(name) == "config");
    if (!result.passed()) {
      return result;
    }
  }
  return SecurityVerdict(std::errc{}, "ok");
}

} // namespace methuselah
