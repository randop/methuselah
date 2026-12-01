#pragma once

#include "methuselah/cli_verifier.hpp"
#include "methuselah/security.hpp"

#include <sys/types.h>

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace methuselah {

// Decides whether the process that invoked the Docker credential helper is a
// genuine, untampered Docker CLI. The verification sequence (ptrace policy,
// tracer, installation trust, pin, memory maps, ...) is CliVerifier's; this
// class adds what is specific to the Docker CLI:
//
//  - its argv does not redirect the daemon or weaken TLS with a global
//    option (--config, --context, --host, -c, -H, --tls*, --debug, -D)
//    before the subcommand;
//  - its start-up environment carries no user-controlled loader, interpreter,
//    registry, or trust-store overrides, with DOCKER_* deny-by-default;
//  - its Docker home is root controlled, including `.docker` and
//    `.docker/config.json` when present.
//
// Every check fails closed: anything that cannot be inspected is reported with
// `std::errc::io_error`, never as success.
class DockerCliVerifier final : public CliVerifier {
public:
  struct Options : CliVerifier::Options {
    Options() : CliVerifier::Options("docker") {}
  };

  [[nodiscard]] static Options default_options();

  DockerCliVerifier() : CliVerifier(default_options()) {}
  explicit DockerCliVerifier(Options options)
      : CliVerifier(std::move(options)) {}

  // Confirms that the verified caller holds a read end of `fd`'s pipe and
  // rejects other readers visible during the /proc scan.
  [[nodiscard]] static SecurityVerdict verify_output_channel(pid_t caller,
                                                             int fd);

  // Pure helpers, exposed for unit tests.

  // `environment` is the raw NUL-separated /proc/<pid>/environ. Returns the
  // offending variable name.
  [[nodiscard]] static std::optional<std::string>
  forbidden_environment(std::string_view environment);

  // Returns the offending global option. Only options before the subcommand
  // are considered: the CLI parses them there, and the subcommand's own flags
  // cannot redirect the daemon or replace its TLS material.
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
};

} // namespace methuselah
