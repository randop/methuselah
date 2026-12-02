#include "config.h"

#include "methuselah/macro_common.hpp"

#include "methuselah/path.hpp"
#include "methuselah/signal_guard.hpp"

#include <spdlog/spdlog.h>

#include <exception>
#include <iostream>
#include <system_error>

namespace methuselah {

std::optional<Config> load_config(const std::filesystem::path &config_path) {
  if (!std::filesystem::exists(config_path)) {
    std::cerr << "ERROR(configuration): config path is missing on "
              << config_path.string() << std::endl;
    return std::nullopt;
  }
  SPDLOG_TRACE("config path OK: {}", config_path.string());

  try {
    return Config::load(config_path);
  } catch (const std::exception &ex) {
    std::cerr << "Failed to parse config file: " << ex.what() << '\n';
    return std::nullopt;
  }
}

UiSettings load_ui_settings() {
  try {
    const std::filesystem::path config_path = resolve_path(kConfigFile);
    if (!std::filesystem::exists(config_path)) {
      return {};
    }
    return Config::load(config_path).ui();
  } catch (const std::exception &ex) {
    SPDLOG_TRACE("ui settings unavailable, using defaults: {}", ex.what());
    return {};
  }
}

void log_if_signalled() {
  if (SignalGuard::received()) {
    SPDLOG_TRACE("application received signal {}, cleaning up...",
                 SignalGuard::signum());
  }
}

bool caller_verified(const char *macro, const SecurityVerdict &verdict) {
  if (verdict.passed()) {
    return true;
  }
  std::cerr << "Error: " << macro << " macro security verification "
            << (verdict.result == std::errc::permission_denied ? "failure"
                                                               : "faulted")
            << ": " << verdict.reason << std::endl;
  return false;
}

} // namespace methuselah
