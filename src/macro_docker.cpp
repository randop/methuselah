#include "config.h"

#include "methuselah/macros.hpp"

#include "methuselah/credential_flow.hpp"
#include "methuselah/docker_cli_verifier.hpp"
#include "methuselah/docker_credentials.hpp"
#include "methuselah/docker_signers.hpp"
#include "methuselah/fd_io.hpp"
#include "methuselah/macro_common.hpp"
#include "methuselah/path.hpp"
#include "methuselah/process_info.hpp"
#include "methuselah/secure_memory.hpp"
#include "methuselah/text_util.hpp"

#include <spdlog/spdlog.h>

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>

#include <unistd.h>

namespace methuselah {
namespace {

constexpr CredentialFlow kDockerFlow{
    .macro = "docker",
    .unlock_title = "docker credentials",
    .verify_caller = &Security::verify_docker,
    .verify_output_channel = &DockerCliVerifier::verify_output_channel,
};

std::optional<std::filesystem::path> docker_gpg_path(std::string_view server) {
  const std::filesystem::path config_path = resolve_path(kConfigFile);
  const auto config = load_config(config_path);
  if (!config) {
    return std::nullopt;
  }

  const auto sections = docker_config_sections(server);
  for (const auto &section : sections) {
    const auto gpg_file = config->gpg_file_for(section);
    if (!gpg_file) {
      continue;
    }
    // Keep the final component intact so open() can reject a symlink.
    return resolve_path(*gpg_file, false);
  }

  std::cerr << "ERROR(configuration): no [" << sections.front()
            << "] gpgfile in " << config_path.string() << std::endl;
  return std::nullopt;
}

// Docker writes the registry address to the helper's stdin. It is not a
// secret, but it is still bounded so a runaway caller cannot grow the helper's
// memory.
std::optional<std::string> read_docker_request() {
  ReadResult read = read_all(STDIN_FILENO, 4096);
  if (!read) {
    std::cerr << (read.error() == ReadError::too_large
                      ? "Error: docker credential helper request is too large"
                      : "Error: cannot read docker credential helper request")
              << std::endl;
    return std::nullopt;
  }

  const std::string_view request = strutil::trim(*read);
  if (request.find('\0') != std::string_view::npos) {
    std::cerr << "Error: docker credential helper request is malformed"
              << std::endl;
    return std::nullopt;
  }
  return std::string(request);
}

int run_docker_get(pid_t caller, const Security &security) {
  if (!verify_output_channel(kDockerFlow, caller)) {
    return EXIT_FAILURE;
  }

  const auto server = read_docker_request();
  if (!server) {
    return EXIT_FAILURE;
  }
  if (!valid_docker_server(*server)) {
    std::cerr << "Error: invalid docker registry address" << std::endl;
    return EXIT_FAILURE;
  }
  SPDLOG_TRACE("docker server: {}", *server);

  const auto signer =
      DockerSigners::load(DockerSigners::default_file(), *server);
  if (!signer) {
    std::cerr << "Error: " << signer.error().reason << std::endl;
    return EXIT_FAILURE;
  }

  SPDLOG_TRACE("processing docker gpg credentials...");
  const auto gpg_path = docker_gpg_path(*server);
  if (!gpg_path) {
    SPDLOG_TRACE("FAIL: docker_gpg_path");
    return EXIT_FAILURE;
  }

  return release_credentials(
      kDockerFlow, {caller, security, *gpg_path, signer, *server},
      [](auto &&plaintext) { return DockerCredentials::parse(plaintext); },
      [&server](const auto &credentials) {
        return credentials.to_credential_helper_json(*server);
      });
}

int run_docker_list(pid_t caller) {
  if (!verify_output_channel(kDockerFlow, caller)) {
    return EXIT_FAILURE;
  }

  // The helper is read-only: it cannot enumerate encrypted files without
  // asking for their passphrases, and it stores nothing. An empty object is
  // the truthful answer to `list`.
  constexpr std::string_view kEmptyList = "{}\n";
  std::cout.flush();
  return secure_write(STDOUT_FILENO, kEmptyList) ? EXIT_SUCCESS : EXIT_FAILURE;
}

// Docker invokes the helper as `docker-credential-methuselah get`, while
// `methuselah --macro=docker get` has the flag in between. The action is the
// first argument that is neither the macro flag nor the `--` delimiter.
std::string_view docker_action(int argc, char **argv) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg{argv[i]};
    if (arg == "--" || arg.starts_with("--macro=")) {
      continue;
    }
    return arg;
  }
  return {};
}

} // namespace

int run_docker_macro(int argc, char **argv, const Security &security) {
  const pid_t caller = ProcessInfo::parent();
  if (!caller_verified("docker", security.verify_docker(caller))) {
    return EXIT_FAILURE;
  }

  const std::string_view action = docker_action(argc, argv);
  if (action.empty()) {
    std::cerr << "Error: missing docker credential helper action" << std::endl;
    return EXIT_FAILURE;
  }
  if (action == "get") {
    return run_docker_get(caller, security);
  }
  if (action == "list") {
    return run_docker_list(caller);
  }
  if (action == "store" || action == "erase") {
    std::cerr << "Error: the docker macro is read-only; edit the GPG-encrypted "
                 "file and its [docker:...] section instead"
              << std::endl;
    return EXIT_FAILURE;
  }
  std::cerr << "Error: unknown docker credential helper action" << std::endl;
  return EXIT_FAILURE;
}

} // namespace methuselah
