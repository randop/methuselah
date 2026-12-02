#pragma once

#include "methuselah/config.hpp"
#include "methuselah/secure_memory.hpp"

#include <memory>
#include <optional>
#include <string>

namespace methuselah {

struct PromptOptions {
  std::string title;
  std::string message;
  int timeout_seconds = 0;
};

struct ConfirmationOptions {
  std::string title;
  std::string message;
  std::string detail;
};

class UiSession {
public:
  // `settings` picks the optional decorations; with none given, the dialog
  // shows neither the frame rate nor the project tag.
  explicit UiSession(UiSettings settings = {});
  ~UiSession();

  UiSession(const UiSession &) = delete;
  UiSession &operator=(const UiSession &) = delete;
  UiSession(UiSession &&) noexcept;
  UiSession &operator=(UiSession &&) noexcept;

  static void silence_trace_logs();
  static void install_log_callback();
  static void install_debug_callback();

  [[nodiscard]] bool ready() const noexcept;
  [[nodiscard]] std::optional<SecureString>
  prompt_password(const PromptOptions &options);
  [[nodiscard]] bool confirm(const ConfirmationOptions &options);

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

} // namespace methuselah
