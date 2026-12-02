#include "config.h"

#include "methuselah/macros.hpp"

#include "methuselah/config.hpp"
#include "methuselah/git_credentials.hpp"
#include "methuselah/gpg_decrypt.hpp"
#include "methuselah/macro_common.hpp"
#include "methuselah/path.hpp"
#include "methuselah/secure_memory.hpp"
#include "methuselah/signal_guard.hpp"
#include "methuselah/ui_session.hpp"

#include <spdlog/spdlog.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <optional>

namespace methuselah {
namespace {

int run_git_flow(const GitPredicate &predicate) {
  const std::filesystem::path config_path = resolve_path(kConfigFile);
  const auto config_file = load_config(config_path);
  if (!config_file) {
    return EXIT_FAILURE;
  }
  const Config &config = *config_file;

  const auto gpg_file = config.gpg_file_for(predicate.host());
  if (!gpg_file) {
    std::cerr << "ERROR(configuration): Missing gpg file on "
              << config_path.string() << std::endl;
    return EXIT_FAILURE;
  }

  const std::filesystem::path gpg_path = resolve_path(*gpg_file);

  SPDLOG_TRACE("git username: {}", predicate.username());
  SPDLOG_TRACE("git gpgfile: {}", gpg_path.string());

  if (std::filesystem::exists(gpg_path)) {
    SPDLOG_TRACE("gpg: OK");
  } else {
    return EXIT_FAILURE;
  }

  GpgDecryptor decryptor;
  auto remembered = decryptor.decrypt_file(gpg_path, SecureString{});
  if (remembered.ok()) {
    predicate.write_credentials(remembered.plaintext());
    return EXIT_SUCCESS;
  }

  UiSession::install_log_callback();
  UiSession ui(config.ui());
  if (!ui.ready()) {
    return EXIT_FAILURE;
  }

  PromptOptions options;
  options.title = "git credentials";
  options.message = kDefaultMessage;

  while (!SignalGuard::received()) {
    std::optional<SecureString> password = ui.prompt_password(options);
    if (!password) {
      break;
    }

    // Wipe the passphrase as soon as decryption returns, or throws.
    auto decrypt_result = [&] {
      const auto wipe = wipe_on_exit(*password);
      return decryptor.decrypt_file(gpg_path, *password);
    }();

    if (decrypt_result.ok()) {
      predicate.write_credentials(decrypt_result.plaintext());
      break;
    }

    std::cerr << "ERROR: credential decryption issue on " << gpg_path << ": "
              << decrypt_result.error() << std::endl;
  }

  log_if_signalled();

  return EXIT_SUCCESS;
}

} // namespace

int run_git_macro(int argc, char **argv, const Security &security) {
  // Git also invokes helpers for "store" and "erase"; only "get" is served.
  if (argc < 3 || std::strcmp(argv[2], "get") != 0) {
    return EXIT_SUCCESS;
  }
  if (!caller_verified("git", security.verify_git())) {
    return EXIT_FAILURE;
  }
  return run_git_flow(GitPredicate::read_from_stdin());
}

} // namespace methuselah
