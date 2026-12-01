#pragma once

#include "methuselah/config.hpp"
#include "methuselah/security.hpp"

#include <filesystem>
#include <optional>

namespace methuselah {

// Text of every passphrase dialog.
inline constexpr char kDefaultMessage[] =
    "Enter the passphrase to     \nunlock your credentials.     ";

inline constexpr char kConfigFile[] = "$HOME/.config/pinentry.methuselah";

// Loads the user's configuration. On failure, says why on stderr and returns
// nullopt.
[[nodiscard]] std::optional<Config>
load_config(const std::filesystem::path &config_path);

// The interactive flows leave their prompt loop on SIGINT/SIGTERM; note it.
void log_if_signalled();

// Every macro verifies its caller the same way. Returns true when the caller
// passed; otherwise says why on stderr and returns false.
[[nodiscard]] bool caller_verified(const char *macro,
                                   const SecurityVerdict &verdict);

} // namespace methuselah
