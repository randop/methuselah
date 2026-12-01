#include "config.h"

#include "methuselah/macros.hpp"

#include "methuselah/aws_cli_verifier.hpp"
#include "methuselah/aws_credentials.hpp"
#include "methuselah/aws_signers.hpp"
#include "methuselah/credential_flow.hpp"
#include "methuselah/macro_common.hpp"
#include "methuselah/path.hpp"
#include "methuselah/process_info.hpp"

#include <spdlog/spdlog.h>

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>

namespace methuselah {
namespace {

constexpr CredentialFlow kAwsFlow{
    .macro = "aws",
    .unlock_title = "aws credentials",
    .verify_caller = &Security::verify_aws,
    .verify_output_channel = &AwsCliVerifier::verify_output_channel,
};

std::optional<std::filesystem::path> aws_gpg_path(const std::string &profile) {
  const std::filesystem::path config_path = resolve_path(kConfigFile);
  const auto config = load_config(config_path);
  if (!config) {
    return std::nullopt;
  }

  const std::string section = "aws:" + profile;
  const auto gpg_file = config->gpg_file_for(section);
  if (!gpg_file) {
    std::cerr << "ERROR(configuration): no [" << section << "] gpgfile in "
              << config_path.string() << std::endl;
    return std::nullopt;
  }
  // Keep the final component intact so open() can reject a symlink.
  return resolve_path(*gpg_file, false);
}

int run_aws_flow(const std::string &profile, pid_t caller,
                 const Security &security) {
  if (!AwsSigners::valid_profile_name(profile)) {
    std::cerr << "Error: invalid aws profile name" << std::endl;
    return EXIT_FAILURE;
  }

  if (!verify_output_channel(kAwsFlow, caller)) {
    return EXIT_FAILURE;
  }

  const auto signer = AwsSigners::load(AwsSigners::default_file(), profile);
  if (!signer) {
    std::cerr << "Error: " << signer.error().reason << std::endl;
    return EXIT_FAILURE;
  }

  SPDLOG_TRACE("PASS: aws cli verification");

  SPDLOG_TRACE("processing aws gpg credentials...");
  const auto gpg_path = aws_gpg_path(profile);
  if (!gpg_path) {
    SPDLOG_TRACE("FAIL: aws_gpg_path");
    return EXIT_FAILURE;
  }

  const std::string subject = "profile " + profile;
  return release_credentials(
      kAwsFlow, {caller, security, *gpg_path, signer, subject},
      [](auto &&plaintext) { return AwsCredentials::parse(plaintext); },
      [](const auto &credentials) {
        return credentials.to_credential_process_json();
      });
}

} // namespace

int run_aws_macro(int argc, char **argv, const Security &security) {
  const pid_t caller = ProcessInfo::parent();
  if (!caller_verified("aws", security.verify_aws(caller))) {
    return EXIT_FAILURE;
  }
  const std::string profile = argc >= 3 ? argv[2] : "default";
  return run_aws_flow(profile, caller, security);
}

} // namespace methuselah
