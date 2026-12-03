#include "methuselah/desktop_theme.hpp"

#include "config.h"

#include "methuselah/path.hpp"
#include "methuselah/security.hpp"
#include "methuselah/text_util.hpp"

#include <boost/property_tree/ini_parser.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/xml_parser.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

namespace methuselah {

namespace {

namespace fs = std::filesystem;
namespace pt = boost::property_tree;

// Theme files are tiny; refusing an oversized file keeps a malformed or
// unrelated file from turning dialog startup into an unbounded read.
constexpr std::uintmax_t kMaxThemeFileBytes = 64 * 1024;

// `gsettings get` prints one short value. Anything larger is not a theme and
// is discarded.
constexpr std::size_t kMaxGsettingsOutput = 256;

// A desktop that cannot answer promptly must not delay the passphrase prompt.
constexpr std::chrono::milliseconds kGsettingsTimeout{500};

// Keep pipe descriptors above stderr so the spawn actions cannot accidentally
// close the child's stdout when the parent started with closed standard FDs.
bool moveAboveStandardDescriptors(int &fd) {
  if (fd > STDERR_FILENO) {
    return true;
  }
  const int replacement = ::fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
  if (replacement == -1) {
    return false;
  }
  ::close(fd);
  fd = replacement;
  return true;
}

std::string_view strip_quotes(std::string_view text) {
  text = strutil::trim(text);
  if (text.size() >= 2) {
    const char first = text.front();
    if ((first == '\'' || first == '"') && text.back() == first) {
      text.remove_prefix(1);
      text.remove_suffix(1);
    }
  }
  return text;
}

// Whether `lower` contains `token` as a whole word. Theme names delimit their
// variants with '-' or ':', so splitting on non-alphanumerics catches
// "Adwaita-dark" and "Breeze:Dark" without matching incidental substrings.
bool has_token(std::string_view lower, std::string_view token) {
  const auto alnum = [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
  };
  std::size_t pos = 0;
  while (pos < lower.size()) {
    while (pos < lower.size() && !alnum(lower[pos])) {
      ++pos;
    }
    const std::size_t start = pos;
    while (pos < lower.size() && alnum(lower[pos])) {
      ++pos;
    }
    if (lower.substr(start, pos - start) == token) {
      return true;
    }
  }
  return false;
}

// A CamelCase suffix such as "AdwaitaDark": the suffix starts with an upper
// case letter after a lower case letter or digit. Plain lower case endings
// such as "flight" are not mistaken for a "light" variant.
bool has_camel_suffix(std::string_view name, std::string_view suffix) {
  if (name.size() <= suffix.size()) {
    return false;
  }
  const std::size_t start = name.size() - suffix.size();
  const char first = name[start];
  const char before = name[start - 1];
  const bool upper = first >= 'A' && first <= 'Z';
  const bool preceded_by_word =
      (before >= 'a' && before <= 'z') || (before >= '0' && before <= '9');
  return upper && preceded_by_word &&
         strutil::ascii_iequals(name.substr(start), suffix);
}

std::optional<bool> parse_bool(std::string_view raw) {
  const std::string value = strutil::ascii_lower(strip_quotes(raw));
  if (value == "true" || value == "yes" || value == "on" || value == "1") {
    return true;
  }
  if (value == "false" || value == "no" || value == "off" || value == "0") {
    return false;
  }
  return std::nullopt;
}

std::optional<pt::ptree> parse_ini(std::string_view contents) {
  try {
    pt::ptree tree;
    std::istringstream input{std::string(contents)};
    pt::ini_parser::read_ini(input, tree);
    return tree;
  } catch (const std::exception &) {
    // A malformed desktop file is not an error worth showing: it only means
    // this source has no usable preference.
    return std::nullopt;
  }
}

std::optional<Theme> theme_from_rgb(std::string_view raw) {
  std::array<int, 4> channels{};
  std::size_t count = 0;
  std::string_view text = strutil::trim(raw);

  while (!text.empty()) {
    if (count == channels.size()) {
      return std::nullopt;
    }
    const std::size_t comma = text.find(',');
    const std::string_view part = strutil::trim(text.substr(0, comma));
    int value = 0;
    const auto parsed =
        std::from_chars(part.data(), part.data() + part.size(), value);
    if (part.empty() || parsed.ec != std::errc{} ||
        parsed.ptr != part.data() + part.size() || value < 0 || value > 255) {
      return std::nullopt;
    }
    channels[count++] = value;
    if (comma == std::string_view::npos) {
      break;
    }
    text.remove_prefix(comma + 1);
    text = strutil::trim(text);
    if (text.empty()) {
      return std::nullopt; // A trailing comma is not a colour.
    }
  }

  if (count < 3) {
    return std::nullopt;
  }
  const int luminance =
      (299 * channels[0] + 587 * channels[1] + 114 * channels[2]) / 1000;
  return luminance < 128 ? Theme::dark : Theme::light;
}

void collect_xsettings(const pt::ptree &node, std::string_view prefix,
                       std::optional<bool> &prefer_dark,
                       std::optional<std::string> &theme_name) {
  for (const auto &[key, child] : node) {
    if (key != "property") {
      continue;
    }
    const auto name = child.get_optional<std::string>("<xmlattr>.name");
    if (!name) {
      continue;
    }
    const std::string path =
        prefix.empty() ? *name : std::string(prefix) + "/" + *name;
    if (const auto value = child.get_optional<std::string>("<xmlattr>.value")) {
      if (path == "Net/ThemeName") {
        theme_name = *value;
      } else if (path == "Gtk/ApplicationPreferDarkTheme") {
        if (const auto parsed = parse_bool(*value)) {
          prefer_dark = *parsed;
        }
      }
    }
    collect_xsettings(child, path, prefer_dark, theme_name);
  }
}

std::optional<std::string> read_file(const fs::path &path) {
  std::error_code ec;
  const std::uintmax_t size = fs::file_size(path, ec);
  if (ec || size == 0 || size > kMaxThemeFileBytes) {
    return std::nullopt;
  }

  std::ifstream input(path, std::ios::binary);
  if (!input) {
    return std::nullopt;
  }
  std::string contents(static_cast<std::size_t>(size), '\0');
  input.read(contents.data(), static_cast<std::streamsize>(contents.size()));
  if (!input ||
      input.gcount() != static_cast<std::streamsize>(contents.size())) {
    return std::nullopt;
  }
  return contents;
}

std::optional<fs::path> config_home() {
  if (const char *value = std::getenv("XDG_CONFIG_HOME");
      value != nullptr && *value != '\0') {
    const fs::path path(value);
    if (path.is_absolute()) {
      return path;
    }
  }
  try {
    return home_path() / ".config";
  } catch (const std::exception &) {
    return std::nullopt;
  }
}

std::string desktop_name() {
  std::string names;
  for (const char *key :
       {"XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP", "DESKTOP_SESSION"}) {
    const char *value = std::getenv(key);
    if (value == nullptr || *value == '\0') {
      continue;
    }
    if (!names.empty()) {
      names.push_back(':');
    }
    names += value;
  }
  return strutil::ascii_lower(names);
}

bool is_kde(std::string_view desktop) {
  return desktop.find("kde") != std::string_view::npos ||
         desktop.find("plasma") != std::string_view::npos;
}

std::string_view gsettings_schema(std::string_view desktop) {
  if (desktop.find("cinnamon") != std::string_view::npos) {
    return "org.cinnamon.desktop.interface";
  }
  if (desktop.find("mate") != std::string_view::npos) {
    return "org.mate.interface";
  }
  if (desktop.find("gnome") != std::string_view::npos ||
      desktop.find("unity") != std::string_view::npos ||
      desktop.find("budgie") != std::string_view::npos ||
      desktop.find("pantheon") != std::string_view::npos) {
    return "org.gnome.desktop.interface";
  }
  return {};
}

std::optional<fs::path> find_gsettings() {
  const char *path = std::getenv("PATH");
  if (path == nullptr || *path == '\0') {
    SPDLOG_TRACE("desktop theme: PATH is unavailable, cannot query gsettings");
    return std::nullopt;
  }

  std::string_view entries{path};
  while (!entries.empty()) {
    const std::size_t colon = entries.find(':');
    const std::string_view entry = entries.substr(0, colon);
    entries.remove_prefix(colon == std::string_view::npos ? entries.size()
                                                          : colon + 1);
    // An empty PATH entry means the current directory. A helper that asks the
    // desktop a question must not run a program planted there.
    if (entry.empty()) {
      continue;
    }
    const auto trusted =
        Security::trusted_executable(fs::path(entry) / "gsettings");
    if (trusted) {
      SPDLOG_TRACE("desktop theme: gsettings executable {}", trusted->string());
      return trusted;
    }
  }
  SPDLOG_TRACE("desktop theme: no trusted gsettings executable on PATH");
  return std::nullopt;
}

// Runs `gsettings get <schema> <key>` with fixed arguments, a minimal
// environment, and a timeout. The executable is already verified as
// root-owned, so the caller's PATH cannot inject code into the credential
// helper through this lookup.
std::optional<std::string> run_gsettings(const fs::path &executable,
                                         std::string_view schema,
                                         std::string_view key) {
  int pipe_fd[2];
  if (::pipe2(pipe_fd, O_CLOEXEC) != 0) {
    return std::nullopt;
  }
  if (!moveAboveStandardDescriptors(pipe_fd[0]) ||
      !moveAboveStandardDescriptors(pipe_fd[1])) {
    ::close(pipe_fd[0]);
    ::close(pipe_fd[1]);
    return std::nullopt;
  }

  posix_spawn_file_actions_t actions;
  int rc = ::posix_spawn_file_actions_init(&actions);
  if (rc != 0) {
    ::close(pipe_fd[0]);
    ::close(pipe_fd[1]);
    return std::nullopt;
  }

  rc = ::posix_spawn_file_actions_adddup2(&actions, pipe_fd[1], STDOUT_FILENO);
  if (rc == 0) {
    rc = ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO,
                                            "/dev/null", O_WRONLY, 0);
  }
  if (rc == 0) {
    rc = ::posix_spawn_file_actions_addclose(&actions, pipe_fd[0]);
  }
  if (rc == 0) {
    rc = ::posix_spawn_file_actions_addclose(&actions, pipe_fd[1]);
  }
  if (rc != 0) {
    ::posix_spawn_file_actions_destroy(&actions);
    ::close(pipe_fd[0]);
    ::close(pipe_fd[1]);
    return std::nullopt;
  }

  std::vector<std::string> arguments{executable.string(), "get",
                                     std::string(schema), std::string(key)};
  std::vector<char *> argv;
  argv.reserve(arguments.size() + 1);
  for (std::string &argument : arguments) {
    argv.push_back(argument.data());
  }
  argv.push_back(nullptr);

  // The dconf backend needs the session bus and the XDG locations. Pass only
  // those instead of the caller's whole environment, so variables such as
  // GSETTINGS_BACKEND cannot make the answer depend on who launched us.
  std::vector<std::string> environment{"LC_ALL=C"};
  for (const char *name :
       {"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME",
        "XDG_DATA_HOME", "XDG_DATA_DIRS", "GSETTINGS_SCHEMA_DIR", "HOME"}) {
    const char *value = std::getenv(name);
    if (value != nullptr && *value != '\0') {
      environment.push_back(std::string(name) + "=" + value);
    }
  }
  std::vector<char *> envp;
  envp.reserve(environment.size() + 1);
  for (std::string &entry : environment) {
    envp.push_back(entry.data());
  }
  envp.push_back(nullptr);

  pid_t child = -1;
  rc = ::posix_spawn(&child, executable.c_str(), &actions, nullptr, argv.data(),
                     envp.data());
  ::posix_spawn_file_actions_destroy(&actions);
  ::close(pipe_fd[1]);
  if (rc != 0) {
    ::close(pipe_fd[0]);
    return std::nullopt;
  }

  std::string output;
  std::array<char, 128> buffer{};
  bool complete = false;
  bool too_large = false;
  const auto deadline = std::chrono::steady_clock::now() + kGsettingsTimeout;

  for (;;) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      break;
    }
    const auto remaining =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
    struct pollfd descriptor{pipe_fd[0], POLLIN, 0};
    const int ready =
        ::poll(&descriptor, 1, static_cast<int>(remaining.count()));
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (ready == 0) {
      break;
    }

    const ssize_t count = ::read(pipe_fd[0], buffer.data(), buffer.size());
    if (count > 0) {
      const auto bytes = static_cast<std::size_t>(count);
      if (output.size() + bytes <= kMaxGsettingsOutput) {
        output.append(buffer.data(), bytes);
      } else {
        too_large = true; // Keep draining so the child cannot block on us.
      }
      continue;
    }
    if (count == 0) {
      complete = true;
      break;
    }
    if (errno == EINTR) {
      continue;
    }
    break;
  }

  ::close(pipe_fd[0]);
  int status = 0;
  pid_t waited = 0;
  while (complete) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      break;
    }
    waited = ::waitpid(child, &status, WNOHANG);
    if (waited < 0 && errno == EINTR) {
      waited = 0;
      continue;
    }
    if (waited != 0) {
      break;
    }
    std::this_thread::sleep_until(
        std::min(deadline, now + std::chrono::milliseconds(5)));
  }
  if (waited == 0) {
    ::kill(child, SIGKILL);
    // SIGKILL does not guarantee immediate exit. Reap outside the prompt's
    // deadline so a child stuck in the kernel cannot hold up the dialog.
    std::thread([child] {
      int status = 0;
      while (::waitpid(child, &status, 0) == -1 && errno == EINTR) {
      }
    }).detach();
    return std::nullopt;
  }

  if (too_large || waited == -1 || !WIFEXITED(status) ||
      WEXITSTATUS(status) != 0) {
    return std::nullopt;
  }
  return std::string(strutil::trim(output));
}

std::optional<std::string> gsettings_get(const fs::path &executable,
                                         std::string_view schema,
                                         std::string_view key) {
  // Without a session bus, GIO would try an X11 autolaunch that can hang a
  // prompt. A desktop that cannot answer is treated as having no preference.
  const char *bus = std::getenv("DBUS_SESSION_BUS_ADDRESS");
  if (bus == nullptr || *bus == '\0') {
    SPDLOG_TRACE("desktop theme: no session bus, skipping gsettings {} {}",
                 schema, key);
    return std::nullopt;
  }
  const auto output = run_gsettings(executable, schema, key);
  if (!output) {
    SPDLOG_TRACE("desktop theme: gsettings {} {} returned nothing", schema,
                 key);
    return std::nullopt;
  }
  SPDLOG_TRACE("desktop theme: gsettings {} {} = '{}'", schema, key, *output);
  return std::string(strip_quotes(*output));
}

std::optional<Theme> query_gsettings(const fs::path &executable,
                                     std::string_view schema) {
  if (const auto value = gsettings_get(executable, schema, "color-scheme")) {
    if (const auto theme = desktop_theme::theme_from_color_scheme(*value)) {
      SPDLOG_TRACE("desktop theme: gsettings {} color-scheme selects {}",
                   schema, theme_text(*theme));
      return theme;
    }
  }
  if (const auto value = gsettings_get(executable, schema, "gtk-theme")) {
    if (const auto theme = desktop_theme::theme_from_name(*value)) {
      SPDLOG_TRACE("desktop theme: gsettings {} gtk-theme selects {}", schema,
                   theme_text(*theme));
      return theme;
    }
    if (!strip_quotes(*value).empty()) {
      // A named regular GTK theme: not every theme says "light" in its name.
      SPDLOG_TRACE("desktop theme: gsettings {} gtk-theme selects light",
                   schema);
      return Theme::light;
    }
  }
  return std::nullopt;
}

std::optional<Theme>
read_theme_file(const fs::path &path,
                std::optional<Theme> (*parser)(std::string_view)) {
  const auto contents = read_file(path);
  if (!contents) {
    SPDLOG_TRACE("desktop theme: no usable settings in {}", path.string());
    return std::nullopt;
  }
  const auto theme = parser(*contents);
  SPDLOG_TRACE("desktop theme: {} -> {}", path.string(),
               theme ? theme_text(*theme) : "no preference");
  return theme;
}

constexpr std::array kKdeThemeKeys{"General.ColorScheme",
                                   "Colors:Window.BackgroundNormal",
                                   "Colors:View.BackgroundNormal"};

std::optional<Theme> kde_theme(const pt::ptree &settings) {
  for (const char *key : kKdeThemeKeys) {
    if (const auto value = settings.get_optional<std::string>(key)) {
      const auto theme = key == kKdeThemeKeys.front()
                             ? desktop_theme::theme_from_name(*value)
                             : theme_from_rgb(*value);
      if (theme) {
        return theme;
      }
    }
  }
  return std::nullopt;
}

std::optional<Theme> read_kde_theme(const std::optional<fs::path> &home) {
  pt::ptree settings;
  const auto merge = [&](const fs::path &directory) {
    if (const auto contents = read_file(directory / "kdeglobals")) {
      if (const auto tree = parse_ini(*contents)) {
        for (const char *key : kKdeThemeKeys) {
          if (settings.get_child_optional(key)) {
            continue;
          }
          if (const auto value = tree->get_optional<std::string>(key)) {
            settings.put(key, *value);
          }
        }
      }
    }
  };

  // The first definition of each key wins: user config, then system
  // directories in XDG_CONFIG_DIRS order.
  if (home) {
    merge(*home);
  }
  const char *value = std::getenv("XDG_CONFIG_DIRS");
  std::string_view dirs = value && *value ? value : "/etc/xdg";
  while (!dirs.empty()) {
    const auto colon = dirs.find(':');
    const fs::path directory(dirs.substr(0, colon));
    if (directory.is_absolute()) {
      merge(directory);
    }
    dirs.remove_prefix(colon == std::string_view::npos ? dirs.size()
                                                       : colon + 1);
  }
  return kde_theme(settings);
}

Theme detect_system_theme() {
  const std::string desktop = desktop_name();
  const bool kde = is_kde(desktop);
  SPDLOG_TRACE("desktop theme: desktop environment '{}'", desktop);

  // GTK_THEME is an explicit override for GTK applications, including the
  // "Theme:dark" form. Honour it before any desktop-wide setting.
  if (const char *gtk_theme = std::getenv("GTK_THEME");
      gtk_theme != nullptr && *gtk_theme != '\0') {
    SPDLOG_TRACE("desktop theme: GTK_THEME='{}'", gtk_theme);
    if (const auto theme = desktop_theme::theme_from_name(gtk_theme)) {
      SPDLOG_TRACE("desktop theme: GTK_THEME selects {}", theme_text(*theme));
      return *theme;
    }
    SPDLOG_TRACE("desktop theme: GTK_THEME selects light");
    return Theme::light;
  }

  const auto config = config_home();
  if (kde) {
    if (const auto theme = read_kde_theme(config)) {
      return *theme;
    }
  }
  if (config) {
    SPDLOG_TRACE("desktop theme: config home {}", config->string());
    if (desktop.find("xfce") != std::string::npos) {
      if (const auto theme =
              read_theme_file(*config / "xfce4" / "xfconf" /
                                  "xfce-perchannel-xml" / "xsettings.xml",
                              desktop_theme::theme_from_xfce_settings)) {
        return *theme;
      }
    }
  }

  const auto executable = find_gsettings();
  const std::string_view schema = gsettings_schema(desktop);
  if (executable && !schema.empty()) {
    SPDLOG_TRACE("desktop theme: querying gsettings schema {}", schema);
    if (const auto theme = query_gsettings(*executable, schema)) {
      return *theme;
    }
  }

  if (config) {
    // GTK 4 writes settings.ini in its own directory; GTK 3 is the fallback
    // for desktops that have not migrated or keep both in sync.
    for (const char *directory : {"gtk-4.0", "gtk-3.0"}) {
      if (const auto theme =
              read_theme_file(*config / directory / "settings.ini",
                              desktop_theme::theme_from_gtk_settings)) {
        return *theme;
      }
    }
  }

  // Tiling window managers often configure their GTK appearance through the
  // GNOME schema even though XDG_CURRENT_DESKTOP does not name GNOME. KDE is
  // excluded because a stale GNOME value must not override kdeglobals.
  if (executable && schema.empty() && !kde) {
    SPDLOG_TRACE("desktop theme: querying fallback GNOME gsettings schema");
    if (const auto theme =
            query_gsettings(*executable, "org.gnome.desktop.interface")) {
      return *theme;
    }
  }

  SPDLOG_TRACE("desktop theme: no preference found, using light");
  return Theme::light;
}

} // namespace

namespace desktop_theme {

std::optional<Theme> theme_from_name(std::string_view name) {
  const std::string_view trimmed = strip_quotes(name);
  const std::string lower = strutil::ascii_lower(trimmed);
  if (lower.empty()) {
    return std::nullopt;
  }
  // HighContrastInverse is GNOME's light-on-dark variant and carries no
  // "dark" in its name.
  if (has_token(lower, "dark") || has_token(lower, "darker") ||
      has_token(lower, "darkest") || has_token(lower, "inverse") ||
      has_camel_suffix(trimmed, "dark") ||
      has_camel_suffix(trimmed, "inverse")) {
    return Theme::dark;
  }
  if (has_token(lower, "light") || has_token(lower, "lighter") ||
      has_token(lower, "lightest") || has_camel_suffix(trimmed, "light")) {
    return Theme::light;
  }
  return std::nullopt;
}

std::optional<Theme> theme_from_color_scheme(std::string_view value) {
  const std::string scheme = strutil::ascii_lower(strip_quotes(value));
  if (scheme == "prefer-dark" || scheme == "dark") {
    return Theme::dark;
  }
  if (scheme == "prefer-light" || scheme == "light") {
    return Theme::light;
  }
  return std::nullopt;
}

std::optional<Theme> theme_from_gtk_settings(std::string_view contents) {
  const auto tree = parse_ini(contents);
  if (!tree) {
    return std::nullopt;
  }
  const auto settings = tree->get_child_optional("Settings");
  if (!settings) {
    return std::nullopt;
  }

  const auto name = settings->get_optional<std::string>("gtk-theme-name");
  if (name) {
    if (const auto theme = theme_from_name(*name)) {
      return theme;
    }
  }
  if (const auto prefer = settings->get_optional<std::string>(
          "gtk-application-prefer-dark-theme")) {
    if (const auto value = parse_bool(*prefer)) {
      return *value ? Theme::dark : Theme::light;
    }
  }
  if (name && !strip_quotes(*name).empty()) {
    // A named theme without a dark marker is the regular, light variant.
    return Theme::light;
  }
  return std::nullopt;
}

std::optional<Theme> theme_from_kde_globals(std::string_view contents) {
  const auto tree = parse_ini(contents);
  return tree ? kde_theme(*tree) : std::nullopt;
}

std::optional<Theme> theme_from_xfce_settings(std::string_view contents) {
  pt::ptree tree;
  try {
    std::istringstream input{std::string(contents)};
    pt::xml_parser::read_xml(input, tree);
  } catch (const std::exception &) {
    return std::nullopt;
  }

  std::optional<bool> prefer_dark;
  std::optional<std::string> theme_name;
  bool found = false;
  for (const auto &[key, channel] : tree) {
    if (key != "channel" ||
        channel.get<std::string>("<xmlattr>.name", "") != "xsettings") {
      continue;
    }
    found = true;
    collect_xsettings(channel, {}, prefer_dark, theme_name);
  }
  if (!found) {
    return std::nullopt;
  }

  if (theme_name) {
    if (const auto theme = theme_from_name(*theme_name)) {
      return theme;
    }
  }
  if (prefer_dark) {
    return *prefer_dark ? Theme::dark : Theme::light;
  }
  if (theme_name && !strip_quotes(*theme_name).empty()) {
    return Theme::light;
  }
  return std::nullopt;
}

} // namespace desktop_theme

Theme resolve_theme(Theme theme) noexcept {
  if (theme != Theme::automatic) {
    return theme;
  }
  try {
    return detect_system_theme();
  } catch (...) {
    // Theme detection is cosmetic: any failure must leave a working dialog.
    return Theme::light;
  }
}

// Only used by the trace messages, which compile out in release builds.
const char *theme_text(Theme theme) noexcept {
  switch (theme) {
  case Theme::automatic:
    return "automatic";
  case Theme::light:
    return "light";
  case Theme::dark:
    return "dark";
  }
  return "unknown";
}

} // namespace methuselah
