#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace methuselah {

// Dialog color scheme, selected by the `theme` key in the `[ui]` section.
// `automatic` follows the desktop's preference and is resolved to light or
// dark when the dialog opens.
enum class Theme { automatic, light, dark };

// Optional dialog settings, read from the `[ui]` section. Decorations are off
// unless the configuration turns them on; the theme follows the desktop by
// default.
struct UiSettings {
  bool fps = false;         // `fps`: show the frame rate counter.
  bool project_tag = false; // `project_tag`: show the name and version banner.
  Theme theme = Theme::automatic; // `theme`: dialog color scheme.
};

class Config {
public:
  [[nodiscard]] static Config load(const std::filesystem::path &path);

  [[nodiscard]] std::optional<std::string>
  gpg_file_for(std::string_view section) const;

  [[nodiscard]] const UiSettings &ui() const noexcept { return ui_; }

private:
  std::vector<std::pair<std::string, std::string>> entries_;
  UiSettings ui_;
};

} // namespace methuselah
