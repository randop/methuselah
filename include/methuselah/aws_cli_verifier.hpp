#pragma once

#include "methuselah/cli_verifier.hpp"
#include "methuselah/security.hpp"

#include <sys/types.h>

#include <filesystem>
#include <iosfwd>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace methuselah {

// Decides whether the process that invoked `credential_process` is a genuine,
// untampered AWS CLI v2. The verification sequence (ptrace policy, tracer,
// installation trust, pin, memory maps, ...) is CliVerifier's; this class
// adds what is specific to the AWS CLI:
//
//  - its argv does not redirect, weaken, or dump what it does with
//    credentials (--endpoint-url, --no-verify-ssl, --debug,
//    `configure export-credentials`, ...);
//  - its start-up environment carries no user-controlled loader, interpreter,
//    endpoint, or trust-store overrides, with the official bundle's own
//    LD_LIBRARY_PATH allowed;
//  - its CLI configuration files are root controlled, with no plugins or
//    auto-prompt activation.
//
// Every check fails closed: anything that cannot be inspected is reported with
// `std::errc::io_error`, never as success.
class AwsCliVerifier final : public CliVerifier {
public:
  struct Options : CliVerifier::Options {
    Options() : CliVerifier::Options("aws") {}
  };

  [[nodiscard]] static Options default_options();

  AwsCliVerifier() : CliVerifier(default_options()) {}
  explicit AwsCliVerifier(Options options) : CliVerifier(std::move(options)) {}

  // Confirms that the verified caller holds a read end of `fd`'s pipe and
  // rejects other readers visible during the /proc scan.
  [[nodiscard]] static SecurityVerdict verify_output_channel(pid_t caller,
                                                             int fd);

  // Pure helpers, exposed for unit tests.

  // `environment` is the raw NUL-separated /proc/<pid>/environ. Returns the
  // offending variable name. Pass the official bundle's trusted directory
  // to allow its exact library path.
  [[nodiscard]] static std::optional<std::string>
  forbidden_environment(std::string_view environment,
                        std::string_view bundle_library_path = {});

  // Scans a trusted AWS config or credentials file for auto-prompt; only
  // the config file can supply plugins.
  [[nodiscard]] static SecurityVerdict scan_cli_config(std::istream &stream,
                                                       bool check_plugins);

  // Returns the offending argument.
  [[nodiscard]] static std::optional<std::string>
  forbidden_arguments(const std::vector<std::string> &args);

  // The shared helpers, see CliVerifier.
  using CliVerifier::executable_mapping_paths;
  using CliVerifier::parse_pin_file;
  using CliVerifier::parse_ptrace_scope;
  using CliVerifier::sha256_hex;
  using CliVerifier::unsafe_mapping;
  using CliVerifier::UnsafeMapping;

private:
  [[nodiscard]] const CliProfile &profile() const noexcept override;
  [[nodiscard]] std::optional<std::string>
  forbidden_argument(const std::vector<std::string> &args) const override;
  [[nodiscard]] std::optional<std::string>
  forbidden_environment_entry(std::string_view environment,
                              const CallerImage &caller) const override;
  [[nodiscard]] SecurityVerdict
  verify_home(std::string_view environment) const override;
  void installation_matched(const std::filesystem::path &candidate,
                            const std::filesystem::path &trusted,
                            CallerImage &caller) const override;
};

} // namespace methuselah
