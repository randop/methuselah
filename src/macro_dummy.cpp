#include "config.h"

#include "methuselah/macros.hpp"

#include "methuselah/macro_common.hpp"
#include "methuselah/secure_memory.hpp"
#include "methuselah/signal_guard.hpp"
#include "methuselah/ui_session.hpp"

#include <cstdlib>
#include <optional>

namespace methuselah {

// Shows the passphrase dialog and discards what is typed; for trying out the
// UI. It reads and verifies nothing, so it never touches credentials.
int run_dummy_macro(int, char **, const Security &) {
  UiSession::install_debug_callback();
  UiSession ui(load_ui_settings());
  if (!ui.ready()) {
    return EXIT_FAILURE;
  }

  PromptOptions options;
  options.title = "dummy";
  options.message = kDefaultMessage;

  while (!SignalGuard::received()) {
    std::optional<SecureString> password = ui.prompt_password(options);
    if (!password) {
      break;
    }
  }

  log_if_signalled();

  return EXIT_SUCCESS;
}

} // namespace methuselah
