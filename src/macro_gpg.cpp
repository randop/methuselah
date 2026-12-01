#include "config.h"

#include "methuselah/macros.hpp"

#include "methuselah/macro_common.hpp"
#include "methuselah/pinentry_server.hpp"

#include <spdlog/spdlog.h>

#include <cstdlib>

namespace methuselah {

int run_gpg_macro(int, char **, const Security &security) {
  SPDLOG_TRACE("gpg security verification...");
  const auto verdict = security.verify_gpg();

  SPDLOG_TRACE("gpg security verification result");
  if (!caller_verified("gpg", verdict)) {
    return EXIT_FAILURE;
  }

  PinentryServer server("gpg credentials", kDefaultMessage);
  return server.run();
}

} // namespace methuselah
