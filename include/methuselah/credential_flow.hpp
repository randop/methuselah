#pragma once

#include "methuselah/cli_signer.hpp"
#include "methuselah/fd_io.hpp"
#include "methuselah/gpg_decrypt.hpp"
#include "methuselah/secure_memory.hpp"
#include "methuselah/security.hpp"
#include "methuselah/signal_guard.hpp"

#include <spdlog/spdlog.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string_view>
#include <system_error>

#include <sys/types.h>
#include <unistd.h>

namespace methuselah {

// What one credential-helper macro (aws, docker) says about itself. The
// sequence they share is release_credentials().
struct CredentialFlow {
  // Names the macro in messages and traces ("aws", "docker").
  std::string_view macro;
  // Passphrase dialog title, also used in "could not unlock <title> for ...".
  std::string_view unlock_title;
  // Re-verifies the CLI after the passphrase prompt.
  SecurityVerdict (Security::*verify_caller)(pid_t) const;
  // Checks the CLI holds a read end of stdout.
  SecurityVerdict (*verify_output_channel)(pid_t caller, int fd);
};

// Check that the verified CLI holds a read end of stdout and that no other
// reader is visible in /proc at this point. This cannot guarantee exclusive
// access. Says why on stderr when it fails.
[[nodiscard]] bool verify_output_channel(const CredentialFlow &flow,
                                         pid_t caller);

// What release_credentials() is asked to release.
struct CredentialRequest {
  pid_t caller;
  const Security &security;
  // The user's encrypted file (symlinks are rejected when it is opened).
  const std::filesystem::path &gpg_path;
  // Signer policy already loaded for the request (a successful lookup).
  const CliSigner::Lookup &signer;
  // What is being asked for, for "could not unlock ... for <subject>".
  std::string_view subject;
};

// The steps of release_credentials() that do not depend on the CLI, kept out
// of line so the template stays small.
namespace credential_flow_detail {

// Opens the encrypted file without following a symlink and checks it is a
// regular file owned by the user and not writable by group or others. Says
// why on stderr; the returned descriptor is invalid on failure.
[[nodiscard]] UniqueFd open_private_file(const std::filesystem::path &path);

// Reuses an unlocked gpg-agent when possible, otherwise asks for the
// passphrase. Unlike the git flow, cancelling is a failure: the CLI must not
// see an empty, "successful" reply.
[[nodiscard]] std::optional<DecryptResult>
unlock(int fd, const std::filesystem::path &file,
       std::string_view required_signer, std::string_view title);

// The passphrase prompt can stay open for a long time. Make sure the process
// that is about to receive the secrets is still the verified CLI.
[[nodiscard]] bool caller_still_trusted(const CredentialFlow &flow,
                                        pid_t caller, const Security &security);

// Writes `json` to stdout and wipes it.
[[nodiscard]] bool write_and_wipe(SecureString &json);

} // namespace credential_flow_detail

// Unlocks the user's encrypted credential file and writes the rendered result
// to stdout, once the caller has been verified, the signer policy loaded and
// the file located.
//
//   parse(plaintext)       -> Result<Credentials>; a failure means the
//                             plaintext is unusable.
//   render(credentials)    -> SecureString to write to stdout.
template <typename Parse, typename Render>
[[nodiscard]] int release_credentials(const CredentialFlow &flow,
                                      const CredentialRequest &request,
                                      Parse &&parse, Render &&render) {
  using namespace credential_flow_detail;

  const UniqueFd file = open_private_file(request.gpg_path);
  if (!file.allocated()) {
    return EXIT_FAILURE;
  }

  SPDLOG_TRACE("unlocking {} credentials...", flow.macro);
  auto unlocked =
      unlock(file.get(), request.gpg_path, *request.signer, flow.unlock_title);
  if (!unlocked) {
    std::cerr << "Error: could not unlock " << flow.unlock_title << " for "
              << request.subject << std::endl;
    return EXIT_FAILURE;
  }

  const auto credentials = parse(unlocked->plaintext());
  if (!credentials) {
    std::cerr << "Error: " << credentials.error().reason << std::endl;
    return EXIT_FAILURE;
  }

  if (!caller_still_trusted(flow, request.caller, request.security) ||
      SignalGuard::received()) {
    return EXIT_FAILURE;
  }

  SecureString json = render(*credentials);
  return write_and_wipe(json) ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace methuselah
