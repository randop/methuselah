#include "methuselah/ui_theme.hpp"

#include "raylib.h"

#include "raygui.h"

namespace methuselah {
namespace {

// Role names follow raygui: `window` is the dialog background, `surface` is
// the base of a raised control, and the `_hover`/`_press` suffixes map to
// raygui's focused and pressed states.
struct Palette {
  Color window;
  Color surface;
  Color surface_hover;
  Color surface_press;
  Color surface_disabled;
  Color line;
  Color border;
  Color border_hover;
  Color border_press;
  Color border_disabled;
  Color text;
  Color text_hover;
  Color text_press;
  Color text_disabled;
  Color formfield;
  Color formfield_hover;
  Color formfield_press;
  Color formfield_text_hover;
  Color formfield_text_press;
  Color scrollbar;
  Color title;
  Color accent;
};

// The light palette mirrors raygui's default style, so the theme switch
// leaves the existing light dialog unchanged.
constexpr Palette kLightPalette{
    .window = {0xf5, 0xf5, 0xf5, 0xff},
    .surface = {0xc9, 0xc9, 0xc9, 0xff},
    .surface_hover = {0xc9, 0xef, 0xfe, 0xff},
    .surface_press = {0x97, 0xe8, 0xff, 0xff},
    .surface_disabled = {0xe6, 0xe9, 0xe9, 0xff},
    .line = {0x90, 0xab, 0xb5, 0xff},
    .border = {0x83, 0x83, 0x83, 0xff},
    .border_hover = {0x5b, 0xb2, 0xd9, 0xff},
    .border_press = {0x04, 0x92, 0xc7, 0xff},
    .border_disabled = {0xb5, 0xc1, 0xc2, 0xff},
    .text = {0x68, 0x68, 0x68, 0xff},
    .text_hover = {0x6c, 0x9b, 0xbc, 0xff},
    .text_press = {0x36, 0x8b, 0xaf, 0xff},
    .text_disabled = {0xae, 0xb7, 0xb8, 0xff},
    .formfield = {0xc9, 0xc9, 0xc9, 0xff},
    .formfield_hover = {0xc9, 0xef, 0xfe, 0xff},
    .formfield_press = {0x97, 0xe8, 0xff, 0xff},
    .formfield_text_hover = {0x6c, 0x9b, 0xbc, 0xff},
    .formfield_text_press = {0x36, 0x8b, 0xaf, 0xff},
    .scrollbar = {0x83, 0x83, 0x83, 0xff},
    .title = {0xc9, 0xc9, 0xc9, 0xff},
    .accent = {0x00, 0x00, 0x8b, 0xff},
};

// Dark palette: neutral-800 for the window, neutral-700/600 for raised
// controls, neutral-200 for text, and orange-200 for focus and pressed states.
constexpr Palette kDarkPalette{
    .window = {0x0a, 0x0a, 0x0a, 0xff},
    .surface = {0x14, 0x14, 0x14, 0xff},
    .surface_hover = {0x1e, 0x1e, 0x1e, 0xff},
    .surface_press = {0xfa, 0xb2, 0x83, 0xff},
    .surface_disabled = {0x1e, 0x1e, 0x1e, 0xff},
    .line = {0x48, 0x48, 0x48, 0xff},
    .border = {0x68, 0x68, 0x68, 0xff},
    .border_hover = {0xfa, 0xb2, 0x83, 0xff},
    .border_press = {0xfa, 0xb2, 0x83, 0xff},
    .border_disabled = {0x1e, 0x1e, 0x1e, 0xff},
    .text = {0xee, 0xee, 0xee, 0xff},
    .text_hover = {0xee, 0xee, 0xee, 0xff},
    .text_press = {0x0a, 0x0a, 0x0a, 0xff},
    .text_disabled = {0x80, 0x80, 0x80, 0xff},
    .formfield = {0x0a, 0x0a, 0x0a, 0xff},
    .formfield_hover = {0x0a, 0x0a, 0x0a, 0xff},
    .formfield_press = {0x0a, 0x0a, 0x0a, 0xff},
    .formfield_text_hover = {0xfa, 0xb2, 0x83, 0xff},
    .formfield_text_press = {0xfa, 0xb2, 0x83, 0xff},
    .scrollbar = {0x60, 0x60, 0x60, 0xff},
    .title = {0x1e, 0x1e, 0x1e, 0xff},
    .accent = {0x9d, 0x7c, 0xd8, 0xff},
};

const Palette &palette_for(Theme theme) noexcept {
  return theme == Theme::dark ? kDarkPalette : kLightPalette;
}

void set_color(int control, int property, Color color) {
  GuiSetStyle(control, property, ColorToInt(color));
}

void set_button_colors(int control, const Palette &p) {
  set_color(control, BASE_COLOR_NORMAL, p.surface);
  set_color(control, BASE_COLOR_FOCUSED, p.surface_hover);
  set_color(control, BASE_COLOR_PRESSED, p.surface_press);
  set_color(control, BASE_COLOR_DISABLED, p.surface_disabled);
  set_color(control, BORDER_COLOR_NORMAL, p.border);
  set_color(control, BORDER_COLOR_FOCUSED, p.border_hover);
  set_color(control, BORDER_COLOR_PRESSED, p.border_press);
  set_color(control, BORDER_COLOR_DISABLED, p.border_disabled);
  set_color(control, TEXT_COLOR_NORMAL, p.text);
  set_color(control, TEXT_COLOR_FOCUSED, p.text_hover);
  set_color(control, TEXT_COLOR_PRESSED, p.text_press);
  set_color(control, TEXT_COLOR_DISABLED, p.text_disabled);
}

void apply_palette(const Palette &p) {
  // Default properties propagate to every control, so the controls below only
  // need to override the roles that differ from the generic surface palette.
  set_color(DEFAULT, BORDER_COLOR_NORMAL, p.border);
  set_color(DEFAULT, BASE_COLOR_NORMAL, p.surface);
  set_color(DEFAULT, TEXT_COLOR_NORMAL, p.text);
  set_color(DEFAULT, BORDER_COLOR_FOCUSED, p.border_hover);
  set_color(DEFAULT, BASE_COLOR_FOCUSED, p.surface_hover);
  set_color(DEFAULT, TEXT_COLOR_FOCUSED, p.text_hover);
  set_color(DEFAULT, BORDER_COLOR_PRESSED, p.border_press);
  set_color(DEFAULT, BASE_COLOR_PRESSED, p.surface_press);
  set_color(DEFAULT, TEXT_COLOR_PRESSED, p.text_press);
  set_color(DEFAULT, BORDER_COLOR_DISABLED, p.border_disabled);
  set_color(DEFAULT, BASE_COLOR_DISABLED, p.surface_disabled);
  set_color(DEFAULT, TEXT_COLOR_DISABLED, p.text_disabled);
  set_color(DEFAULT, LINE_COLOR, p.line);
  set_color(DEFAULT, BACKGROUND_COLOR, p.window);

  set_button_colors(BUTTON, p);
  set_button_colors(TOGGLE, p);

  set_color(LABEL, TEXT_COLOR_NORMAL, p.text);
  set_color(LABEL, TEXT_COLOR_FOCUSED, p.text_hover);
  set_color(LABEL, TEXT_COLOR_PRESSED, p.text_press);
  set_color(LABEL, TEXT_COLOR_DISABLED, p.text_disabled);

  // The text field sits on the window, not on a raised surface, so it keeps
  // the form-field background and uses the accent only for its text states.
  set_color(TEXTBOX, BASE_COLOR_NORMAL, p.formfield);
  set_color(TEXTBOX, BASE_COLOR_FOCUSED, p.formfield_hover);
  set_color(TEXTBOX, BASE_COLOR_PRESSED, p.formfield_press);
  set_color(TEXTBOX, BASE_COLOR_DISABLED, p.surface_disabled);
  set_color(TEXTBOX, BORDER_COLOR_NORMAL, p.border);
  set_color(TEXTBOX, BORDER_COLOR_FOCUSED, p.border_hover);
  set_color(TEXTBOX, BORDER_COLOR_PRESSED, p.border_press);
  set_color(TEXTBOX, BORDER_COLOR_DISABLED, p.border_disabled);
  set_color(TEXTBOX, TEXT_COLOR_NORMAL, p.text);
  set_color(TEXTBOX, TEXT_COLOR_FOCUSED, p.formfield_text_hover);
  set_color(TEXTBOX, TEXT_COLOR_PRESSED, p.formfield_text_press);
  set_color(TEXTBOX, TEXT_COLOR_DISABLED, p.text_disabled);

  // The window title bar and the scroll panel have their own surfaces.
  set_color(STATUSBAR, BASE_COLOR_NORMAL, p.title);
  set_color(STATUSBAR, BASE_COLOR_FOCUSED, p.title);
  set_color(STATUSBAR, BASE_COLOR_PRESSED, p.title);
  set_color(STATUSBAR, BASE_COLOR_DISABLED, p.surface_disabled);
  set_color(STATUSBAR, BORDER_COLOR_NORMAL, p.border);
  set_color(STATUSBAR, BORDER_COLOR_FOCUSED, p.border_hover);
  set_color(STATUSBAR, BORDER_COLOR_PRESSED, p.border_press);
  set_color(STATUSBAR, BORDER_COLOR_DISABLED, p.border_disabled);
  set_color(STATUSBAR, TEXT_COLOR_NORMAL, p.text);
  set_color(STATUSBAR, TEXT_COLOR_FOCUSED, p.text_hover);
  set_color(STATUSBAR, TEXT_COLOR_PRESSED, p.text_press);
  set_color(STATUSBAR, TEXT_COLOR_DISABLED, p.text_disabled);

  set_color(LISTVIEW, BORDER_COLOR_NORMAL, p.border);
  set_color(LISTVIEW, BORDER_COLOR_FOCUSED, p.border_hover);
  set_color(LISTVIEW, BORDER_COLOR_PRESSED, p.border_press);
  set_color(LISTVIEW, BORDER_COLOR_DISABLED, p.border_disabled);
  set_color(LISTVIEW, TEXT_COLOR_NORMAL, p.text);
  set_color(LISTVIEW, TEXT_COLOR_FOCUSED, p.text_hover);
  set_color(LISTVIEW, TEXT_COLOR_PRESSED, p.text_press);
  set_color(LISTVIEW, TEXT_COLOR_DISABLED, p.text_disabled);

  // GuiScrollBar draws its slider with the slider border colors.
  set_color(SLIDER, BORDER_COLOR_NORMAL, p.scrollbar);
  set_color(SLIDER, BORDER_COLOR_FOCUSED, p.border_hover);
  set_color(SLIDER, BORDER_COLOR_PRESSED, p.border_press);
  set_color(SLIDER, BORDER_COLOR_DISABLED, p.border_disabled);
}

} // namespace

void apply_theme(Theme theme) { apply_palette(palette_for(theme)); }

Color theme_accent(Theme theme) noexcept { return palette_for(theme).accent; }

} // namespace methuselah
