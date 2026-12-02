#pragma once

#include "methuselah/config.hpp"

#include "raylib.h"

namespace methuselah {

// Replaces raygui's colors with the palette for `theme`. Call this before
// GuiSetFont(): the first raygui style call loads its default style, which
// would otherwise replace a font that was set first. Text metrics are left
// untouched so the dialog keeps its size and alignment.
void apply_theme(Theme theme);

// Color for the optional project tag, chosen to stay readable on the theme
// background.
[[nodiscard]] Color theme_accent(Theme theme) noexcept;

} // namespace methuselah
