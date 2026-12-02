#include "config.h"

#include "methuselah/macros.hpp"

#include "methuselah/macro_common.hpp"
#include "methuselah/secure_memory.hpp"
#include "methuselah/signal_guard.hpp"
#include "methuselah/ui_session.hpp"

#include <cstdlib>
#include <optional>

#include <unistd.h>

namespace methuselah {
namespace {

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

} // namespace

int run_ssh_macro(int, char **, const Security &security) {
  if (!caller_verified("ssh", security.verify_ssh())) {
    return EXIT_FAILURE;
  }
  return run_ssh_flow();
}

} // namespace methuselah
