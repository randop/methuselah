#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace methuselah {

// Optional dialog decorations, read from the `[ui]` section. Both are off
// unless the configuration turns them on.
struct UiSettings {
  bool fps = false;         // `fps`: show the frame rate counter.
  bool project_tag = false; // `project_tag`: show the name and version banner.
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
