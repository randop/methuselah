#include "config.h"

#include "methuselah/macros.hpp"

#include "methuselah/macro_common.hpp"
#include "methuselah/secure_memory.hpp"
#include "methuselah/signal_guard.hpp"
#include "methuselah/ui_session.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <optional>
#include <string_view>

#include <unistd.h>

namespace methuselah {
namespace {

bool is_host_key_confirmation(std::string_view prompt) {
  constexpr std::string_view kPrompt =
      "are you sure you want to continue connecting";
  return std::search(prompt.begin(), prompt.end(), kPrompt.begin(),
                     kPrompt.end(), [](char lhs, char rhs) {
                       return std::tolower(static_cast<unsigned char>(lhs)) ==
                              std::tolower(static_cast<unsigned char>(rhs));
                     }) != prompt.end();
}

int run_ssh_flow() {
  UiSession::install_log_callback();
  UiSession ui(load_ui_settings());
  if (!ui.ready()) {
    return EXIT_FAILURE;
  }

  PromptOptions options;
  options.title = "ssh agent";
  options.message = kDefaultMessage;

  while (!SignalGuard::received()) {
    std::optional<SecureString> password = ui.prompt_password(options);
    if (!password) {
      break;
    }
    const auto wipe = wipe_on_exit(*password);
    password->push_back('\n');
    const bool written = secure_write(STDOUT_FILENO, *password);
    if (!written) {
      return EXIT_FAILURE;
    }
    break;
  }

  log_if_signalled();

  return EXIT_SUCCESS;
}

int run_ssh_confirmation_flow(std::string_view prompt) {
  UiSession::install_log_callback();
  UiSession ui(load_ui_settings());
  if (!ui.ready()) {
    return EXIT_FAILURE;
  }

  ConfirmationOptions options;
  options.title = "SSH host key verification";
  options.message = prompt;
  options.detail =
      "This host key is not yet trusted. Verify the host and its fingerprint "
      "using a trusted source before accepting.";

  const bool accepted = ui.confirm(options);
  const std::string_view response = accepted ? "yes\n" : "no\n";
  return secure_write(STDOUT_FILENO, response) ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace

int run_ssh_macro(int argc, char **argv, const Security &security) {
  if (!caller_verified("ssh", security.verify_ssh())) {
    return EXIT_FAILURE;
  }

  if (argc >= 3 && argv[2] != nullptr && is_host_key_confirmation(argv[2])) {
    return run_ssh_confirmation_flow(argv[2]);
  }
  return run_ssh_flow();
}

} // namespace methuselah
