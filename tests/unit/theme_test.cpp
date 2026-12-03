// Unit tests for desktop light/dark theme detection: the pure parsers for GTK,
// KDE, XFCE, and portal-style settings, plus the `theme` config values.
//
// Run with: meson test -C .build

#include "methuselah/config.hpp"
#include "methuselah/desktop_theme.hpp"

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <system_error>

#include <unistd.h>

using namespace methuselah;

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                            \
  do {                                                                         \
    ++g_checks;                                                                \
    if (!(cond)) {                                                             \
      ++g_failures;                                                            \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
    }                                                                          \
  } while (0)

void test_theme_name() {
  CHECK(desktop_theme::theme_from_name("Adwaita-dark") == Theme::dark);
  CHECK(desktop_theme::theme_from_name("Breeze:Dark") == Theme::dark);
  CHECK(desktop_theme::theme_from_name("AdwaitaDark") == Theme::dark);
  CHECK(desktop_theme::theme_from_name("HighContrastInverse") == Theme::dark);
  CHECK(desktop_theme::theme_from_name("Yaru-light") == Theme::light);
  CHECK(desktop_theme::theme_from_name("YaruLight") == Theme::light);
  CHECK(!desktop_theme::theme_from_name("Adwaita").has_value());
  CHECK(!desktop_theme::theme_from_name("flight").has_value());
  CHECK(!desktop_theme::theme_from_name("").has_value());
}

void test_color_scheme() {
  CHECK(desktop_theme::theme_from_color_scheme("prefer-dark") == Theme::dark);
  CHECK(desktop_theme::theme_from_color_scheme("'prefer-dark'") == Theme::dark);
  CHECK(desktop_theme::theme_from_color_scheme("PREFER-LIGHT") == Theme::light);
  CHECK(!desktop_theme::theme_from_color_scheme("default").has_value());
  CHECK(!desktop_theme::theme_from_color_scheme("no-preference").has_value());
}

void test_gtk_settings() {
  CHECK(desktop_theme::theme_from_gtk_settings(
            "[Settings]\ngtk-theme-name=Adwaita-dark\n") == Theme::dark);
  CHECK(desktop_theme::theme_from_gtk_settings(
            "[Settings]\ngtk-application-prefer-dark-theme=true\n") ==
        Theme::dark);
  CHECK(desktop_theme::theme_from_gtk_settings(
            "[Settings]\ngtk-application-prefer-dark-theme=false\n") ==
        Theme::light);
  CHECK(desktop_theme::theme_from_gtk_settings(
            "[Settings]\ngtk-theme-name=Adwaita\n") == Theme::light);
  // A named dark theme wins over the (often stale) prefer-dark flag.
  CHECK(desktop_theme::theme_from_gtk_settings(
            "[Settings]\ngtk-theme-name=Adwaita-dark\n"
            "gtk-application-prefer-dark-theme=false\n") == Theme::dark);
  CHECK(!desktop_theme::theme_from_gtk_settings("[Settings]\n").has_value());
  CHECK(!desktop_theme::theme_from_gtk_settings("not an ini file").has_value());
}

void test_kde_globals() {
  CHECK(desktop_theme::theme_from_kde_globals(
            "[General]\nColorScheme=BreezeDark\n") == Theme::dark);
  CHECK(desktop_theme::theme_from_kde_globals(
            "[General]\nColorScheme=BreezeLight\n") == Theme::light);
  CHECK(desktop_theme::theme_from_kde_globals(
            "[Colors:Window]\nBackgroundNormal=35,38,41\n") == Theme::dark);
  CHECK(desktop_theme::theme_from_kde_globals(
            "[Colors:Window]\nBackgroundNormal=239, 240, 241\n") ==
        Theme::light);
  CHECK(!desktop_theme::theme_from_kde_globals(
             "[Colors:Window]\nBackgroundNormal=bad\n")
             .has_value());
  CHECK(!desktop_theme::theme_from_kde_globals(
             "[Colors:Window]\nBackgroundNormal=35,38,41,\n")
             .has_value());
  CHECK(!desktop_theme::theme_from_kde_globals("").has_value());
}

void test_xfce_settings() {
  const std::string dark_name =
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
      "<channel name=\"xsettings\" version=\"1.0\">\n"
      "  <property name=\"Net\" type=\"empty\">\n"
      "    <property name=\"ThemeName\" type=\"string\" "
      "value=\"Adwaita-dark\"/>\n"
      "  </property>\n"
      "</channel>\n";
  CHECK(desktop_theme::theme_from_xfce_settings(dark_name) == Theme::dark);

  const std::string prefer_dark =
      "<channel name=\"xsettings\" version=\"1.0\">\n"
      "  <property name=\"Gtk\" type=\"empty\">\n"
      "    <property name=\"ApplicationPreferDarkTheme\" type=\"bool\" "
      "value=\"true\"/>\n"
      "  </property>\n"
      "</channel>\n";
  CHECK(desktop_theme::theme_from_xfce_settings(prefer_dark) == Theme::dark);

  const std::string light =
      "<channel name=\"xsettings\" version=\"1.0\">\n"
      "  <property name=\"Net\" type=\"empty\">\n"
      "    <property name=\"ThemeName\" type=\"string\" value=\"Greybird\"/>\n"
      "  </property>\n"
      "  <property name=\"Gtk\" type=\"empty\">\n"
      "    <property name=\"ApplicationPreferDarkTheme\" type=\"bool\" "
      "value=\"false\"/>\n"
      "  </property>\n"
      "</channel>\n";
  CHECK(desktop_theme::theme_from_xfce_settings(light) == Theme::light);

  CHECK(!desktop_theme::theme_from_xfce_settings("<not-xml").has_value());
  CHECK(!desktop_theme::theme_from_xfce_settings(
             "<channel name=\"other\" version=\"1.0\"/>\n")
             .has_value());
}

void test_resolution() {
  CHECK(resolve_theme(Theme::light) == Theme::light);
  CHECK(resolve_theme(Theme::dark) == Theme::dark);

  // The automatic path is deterministic while GTK_THEME is set: the
  // environment override is consulted before any desktop file or command.
  const char *previous = std::getenv("GTK_THEME");
  const std::optional<std::string> saved =
      previous ? std::optional<std::string>(previous) : std::nullopt;

  CHECK(::setenv("GTK_THEME", "Adwaita-dark", 1) == 0);
  CHECK(resolve_theme(Theme::automatic) == Theme::dark);
  CHECK(::setenv("GTK_THEME", "Adwaita", 1) == 0);
  CHECK(resolve_theme(Theme::automatic) == Theme::light);

  if (saved) {
    CHECK(::setenv("GTK_THEME", saved->c_str(), 1) == 0);
  } else {
    CHECK(::unsetenv("GTK_THEME") == 0);
  }
}

class ScopedEnv {
public:
  ScopedEnv(const char *name, const char *value) : name_(name) {
    if (const char *previous = std::getenv(name)) {
      saved_ = previous;
    }
    CHECK((value ? ::setenv(name, value, 1) : ::unsetenv(name)) == 0);
  }

  ~ScopedEnv() {
    CHECK((saved_ ? ::setenv(name_, saved_->c_str(), 1) : ::unsetenv(name_)) ==
          0);
  }

private:
  const char *name_;
  std::optional<std::string> saved_;
};

class ThemeTestDirectory {
public:
  ThemeTestDirectory() {
    char pattern[] = "/tmp/methuselah-theme.XXXXXX";
    if (::mkdtemp(pattern) != nullptr) {
      path = pattern;
    }
    CHECK(!path.empty());
  }

  ~ThemeTestDirectory() {
    if (!path.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
      CHECK(!ec);
    }
  }

  std::filesystem::path path;
};

void test_kde_resolution() {
  ThemeTestDirectory dir;
  if (dir.path.empty()) {
    return;
  }
  const auto first = dir.path / "first";
  const auto second = dir.path / "second";
  CHECK(std::filesystem::create_directory(first));
  CHECK(std::filesystem::create_directory(second));
  const auto system_dirs = first.string() + ":" + second.string();
  const ScopedEnv gtk_theme("GTK_THEME", nullptr);
  const ScopedEnv desktop("XDG_CURRENT_DESKTOP", "KDE");
  const ScopedEnv session("XDG_SESSION_DESKTOP", nullptr);
  const ScopedEnv legacy_session("DESKTOP_SESSION", nullptr);
  const ScopedEnv config_home("XDG_CONFIG_HOME", dir.path.c_str());
  const ScopedEnv config_dirs("XDG_CONFIG_DIRS", system_dirs.c_str());
  const ScopedEnv path("PATH", dir.path.c_str());

  CHECK(std::ofstream(first / "kdeglobals")
        << "[General]\nColorScheme=BreezeDark\n");
  CHECK(std::ofstream(second / "kdeglobals")
        << "[General]\nColorScheme=BreezeLight\n"
           "[Colors:Window]\nBackgroundNormal=35,38,41\n");
  CHECK(resolve_theme(Theme::automatic) == Theme::dark);
  CHECK(std::ofstream(dir.path / "kdeglobals")
        << "[General]\nColorScheme=BreezeLight\n");
  CHECK(resolve_theme(Theme::automatic) == Theme::light);
  // The user scheme replaces the system name but inherits the background.
  CHECK(std::ofstream(dir.path / "kdeglobals")
        << "[General]\nColorScheme=Custom\n");
  CHECK(resolve_theme(Theme::automatic) == Theme::dark);
}

void test_untrusted_gsettings() {
  ThemeTestDirectory dir;
  if (dir.path.empty()) {
    return;
  }
  const auto candidate = dir.path / "gsettings";
  CHECK(std::ofstream(candidate) << "#!/bin/sh\n"
                                    ": > \"$XDG_CONFIG_HOME/executed\"\n"
                                    "printf 'prefer-dark\\n'\n");
  std::filesystem::permissions(candidate, std::filesystem::perms::owner_exec,
                               std::filesystem::perm_options::add);
  CHECK(::access(candidate.c_str(), X_OK) == 0);

  const ScopedEnv gtk_theme("GTK_THEME", nullptr);
  const ScopedEnv desktop("XDG_CURRENT_DESKTOP", "GNOME");
  const ScopedEnv session("XDG_SESSION_DESKTOP", nullptr);
  const ScopedEnv legacy_session("DESKTOP_SESSION", nullptr);
  const ScopedEnv config_home("XDG_CONFIG_HOME", dir.path.c_str());
  const ScopedEnv path("PATH", dir.path.c_str());
  const ScopedEnv bus("DBUS_SESSION_BUS_ADDRESS", "unix:path=/unused");

  CHECK(resolve_theme(Theme::automatic) == Theme::light);
  CHECK(!std::filesystem::exists(dir.path / "executed"));
}

void test_config_theme() {
  char dir[] = "/tmp/methuselah-theme.XXXXXX";
  if (::mkdtemp(dir) == nullptr) {
    std::printf("SKIP config theme: cannot create test directory\n");
    return;
  }
  const std::filesystem::path file = std::filesystem::path(dir) / "config.ini";
  const auto write = [&](const std::string &text) {
    std::ofstream(file, std::ios::trunc) << text;
  };
  const auto load_throws = [&](const std::string &text) {
    write(text);
    try {
      (void)Config::load(file);
      return false;
    } catch (const std::exception &) {
      return true;
    }
  };

  write("[ui]\n");
  CHECK(Config::load(file).ui().theme == Theme::automatic);
  write("[other]\ngpgfile=/x\n");
  CHECK(Config::load(file).ui().theme == Theme::automatic);
  write("[ui]\ntheme=auto\n");
  CHECK(Config::load(file).ui().theme == Theme::automatic);
  write("[ui]\ntheme=AUTO\n");
  CHECK(Config::load(file).ui().theme == Theme::automatic);
  write("[ui]\ntheme=light\n");
  CHECK(Config::load(file).ui().theme == Theme::light);
  write("[ui]\ntheme=dark\n");
  CHECK(Config::load(file).ui().theme == Theme::dark);
  CHECK(load_throws("[ui]\ntheme=system\n"));
  CHECK(load_throws("[ui]\ntheme=\n"));

  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

} // namespace

int main() {
  test_theme_name();
  test_color_scheme();
  test_gtk_settings();
  test_kde_globals();
  test_xfce_settings();
  test_resolution();
  test_kde_resolution();
  test_untrusted_gsettings();
  test_config_theme();

  std::printf("%d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
