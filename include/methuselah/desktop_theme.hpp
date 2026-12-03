#pragma once

#include "methuselah/config.hpp"

#include <optional>
#include <string_view>

namespace methuselah {

// Resolves a configured dialog theme to a concrete light or dark palette.
// `Theme::automatic` follows the Linux desktop's preference; light is kept
// when no desktop states one, so a missing or unreadable setting never keeps
// the prompt from opening.
[[nodiscard]] Theme resolve_theme(Theme theme) noexcept;

// Human-readable name of a configured theme for trace logging. `automatic`
// is the configured value, not the palette that was resolved from the desktop.
[[nodiscard]] const char *theme_text(Theme theme) noexcept;

// Pure parsers for the desktop settings the detector understands. They are
// public so the rules can be tested without a graphical session.
namespace desktop_theme {

// GTK/KDE theme name. "Adwaita-dark" and "Breeze:Dark" are dark,
// "Yaru-light" is light, and a plain name such as "Adwaita" states neither.
[[nodiscard]] std::optional<Theme> theme_from_name(std::string_view name);

// org.freedesktop.appearance `color-scheme` values. "prefer-dark" and
// "prefer-light" are explicit; "default" and "no-preference" leave the choice
// open. Single quotes from `gsettings get` are accepted.
[[nodiscard]] std::optional<Theme>
theme_from_color_scheme(std::string_view value);

// The `[Settings]` keys of a GTK settings.ini.
[[nodiscard]] std::optional<Theme>
theme_from_gtk_settings(std::string_view contents);

// `[General] ColorScheme` and `[Colors:Window] BackgroundNormal` of
// kdeglobals. The background is the fallback for custom scheme names that do
// not say light or dark.
[[nodiscard]] std::optional<Theme>
theme_from_kde_globals(std::string_view contents);

// XFCE's xsettings.xml, which stores the GTK theme and dark-mode preference
// when no GTK settings.ini is present.
[[nodiscard]] std::optional<Theme>
theme_from_xfce_settings(std::string_view contents);

} // namespace desktop_theme

} // namespace methuselah
