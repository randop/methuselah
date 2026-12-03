#include "methuselah/ui_session.hpp"

#include "config.h"
#include "hack_font.h"
#include "methuselah/desktop_theme.hpp"
#include "methuselah/secure_memory.hpp"
#include "methuselah/signal_guard.hpp"
#include "methuselah/ui_theme.hpp"
#include "shader_sdf.h"

#include "raylib.h"

#define RAYGUI_IMPLEMENTATION
#include "raygui.h"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <iostream>
#include <memory>
#include <string_view>

namespace methuselah {
namespace {

void raylib_log_callback(int log_level, const char *text, va_list args) {
  const char *prefix = nullptr;
  switch (log_level) {
  case LOG_TRACE:
    prefix = "TRACE";
    break;
  case LOG_DEBUG:
    prefix = "DEBUG";
    break;
  case LOG_INFO:
    prefix = "INFO";
    break;
  case LOG_WARNING:
    prefix = "WARN";
    break;
  case LOG_ERROR:
    prefix = "ERROR";
    break;
  case LOG_FATAL:
    prefix = "FATAL";
    break;
  default:
    prefix = "?";
    break;
  }

  char formatted[1024];
  vsnprintf(formatted, sizeof(formatted), text, args);
  SPDLOG_TRACE("<{}> {}", prefix, formatted);
  (void)prefix;
}

void raylib_debug_callback(int log_level, const char *text, va_list args) {
  const char *prefix = nullptr;
  switch (log_level) {
  case LOG_TRACE:
    prefix = "TRACE";
    break;
  case LOG_DEBUG:
    prefix = "DEBUG";
    break;
  case LOG_INFO:
    prefix = "INFO";
    break;
  case LOG_WARNING:
    prefix = "WARN";
    break;
  case LOG_ERROR:
    prefix = "ERROR";
    break;
  case LOG_FATAL:
    prefix = "FATAL";
    break;
  default:
    prefix = "?";
    break;
  }

  char formatted[2048];
  vsnprintf(formatted, sizeof(formatted), text, args);
  SPDLOG_INFO("<{}> {}", prefix, formatted);
}

struct PasswordPromptLayout {
  Rectangle message{};
  Rectangle input{};
  Rectangle reveal{};
  Rectangle continue_button{};
  Rectangle cancel_button{};
};

struct ConfirmationPromptLayout {
  Rectangle message{};
  Rectangle detail{};
  Rectangle reject_button{};
  Rectangle accept_button{};
};

// The passphrase dialog is 10% larger than its original 600x250 layout so the
// input, buttons, and message area grow together instead of leaving empty
// space around fixed-size controls.
constexpr float kPassphraseScale = 1.1f;
constexpr float kPassphraseWidth = 600.0f * kPassphraseScale;
constexpr float kPassphraseHeight = 300.0f * kPassphraseScale;

ConfirmationPromptLayout confirmation_prompt_layout(Rectangle window) {
  constexpr float kPadding = 24.0f;
  constexpr float kButtonHeight = 36.0f;

  ConfirmationPromptLayout layout;
  const float button_y = window.y + window.height - kButtonHeight - kPadding;
  constexpr float kDetailHeight = 120.0f;
  const float detail_y = button_y - kDetailHeight - 12.0f;
  const float message_y = window.y + 44.0f;
  const float text_width = window.width - 2.0f * kPadding;
  layout.message = {window.x + kPadding, message_y, text_width,
                    detail_y - message_y - 12.0f};
  layout.detail = {window.x + kPadding, detail_y, text_width, kDetailHeight};

  const float button_width = (window.width - 3.0f * kPadding) / 2.0f;
  layout.reject_button = {window.x + kPadding, button_y, button_width,
                          kButtonHeight};
  layout.accept_button = {layout.reject_button.x + button_width + kPadding,
                          button_y, button_width, kButtonHeight};
  return layout;
}

float wrapped_text_height(std::string_view text, float width, Font font,
                          int size) {
  const int spacing = GuiGetStyle(DEFAULT, TEXT_SPACING);
  const int line_height = size + GuiGetStyle(DEFAULT, TEXT_LINE_SPACING);
  float height = 0.0f;
  for (;;) {
    const auto newline = text.find('\n');
    const std::string line(text.substr(0, newline));
    const float line_width =
        MeasureTextEx(font, line.c_str(), size, spacing).x + spacing;
    // Leave room for words moved to the next row by raygui.
    height +=
        line_height *
        (line_width <= width ? 1.0f : std::ceil(2.0f * line_width / width));
    if (newline == std::string_view::npos) {
      return height;
    }
    text.remove_prefix(newline + 1);
  }
}

PasswordPromptLayout password_prompt_layout(Rectangle window,
                                            const char *message) {
  // GuiWindowBox keeps a fixed title bar; everything else follows the dialog
  // scale so the controls keep their proportions.
  constexpr float kStatusBarHeight = 24.0f;
  constexpr float kButtonHeight = 24.0f * kPassphraseScale;
  constexpr float kButtonPadding = 12.0f * kPassphraseScale;
  constexpr float kInputHeight = 26.0f * kPassphraseScale;
  constexpr float kRevealGap = 4.0f * kPassphraseScale;
  constexpr float kMessagePadding = 24.0f * kPassphraseScale;
  constexpr float kMessageTop = 44.0f * kPassphraseScale;
  constexpr float kMessageGap = 12.0f * kPassphraseScale;

  PasswordPromptLayout layout;
  const float button_y =
      window.y + window.height - kButtonHeight - kButtonPadding;

  layout.input.x = window.x + kButtonPadding;
  layout.input.width = window.width - 2.0f * kButtonPadding;
  layout.input.height = kInputHeight;
  if (message == nullptr) {
    layout.input.y = window.y + kStatusBarHeight + kButtonPadding;
  } else {
    layout.input.y = button_y - kMessageGap - kInputHeight;
    const float message_y = window.y + kMessageTop;
    layout.message = {window.x + kMessagePadding, message_y,
                      window.width - 2.0f * kMessagePadding,
                      layout.input.y - kMessageGap - message_y};
  }

  layout.reveal = {layout.input.x + layout.input.width - kInputHeight,
                   layout.input.y, kInputHeight, kInputHeight};
  layout.input.width -= kRevealGap + kInputHeight;

  const float button_width = (window.width - 3.0f * kButtonPadding) / 2.0f;
  layout.continue_button = {window.x + kButtonPadding, button_y, button_width,
                            kButtonHeight};
  layout.cancel_button = {layout.continue_button.x + button_width +
                              kButtonPadding,
                          button_y, button_width, kButtonHeight};

  return layout;
}

void draw_password_overlay(Rectangle input, const char *password,
                           Color background, Font font) {
  if (password == nullptr || password[0] == '\0') {
    return;
  }

  const float border = static_cast<float>(GuiGetStyle(TEXTBOX, BORDER_WIDTH));
  const float padding = static_cast<float>(GuiGetStyle(TEXTBOX, TEXT_PADDING));
  const float font_size = static_cast<float>(GuiGetStyle(DEFAULT, TEXT_SIZE));
  const float spacing = static_cast<float>(GuiGetStyle(DEFAULT, TEXT_SPACING));
  const float star_advance = static_cast<float>(GuiGetTextWidth("*"));
  const float available_width = input.width - 2.0f * (border + padding);
  if (available_width <= 0.0f || star_advance <= 0.0f) {
    return;
  }

  const int password_chars = GetCodepointCount(password);
  const float password_width =
      static_cast<float>(password_chars) * star_advance;

  // Leave the right edge free when the text scrolls so the caret stays visible.
  const bool scrolls = password_width > available_width;
  const float mask_width = std::min(
      password_width, available_width - (scrolls ? star_advance : 0.0f));
  if (mask_width <= 0.0f) {
    return;
  }

  const int max_stars =
      std::max(1, static_cast<int>(mask_width / star_advance));
  const int star_count = std::min(password_chars, max_stars);
  const std::string stars(static_cast<std::size_t>(star_count), '*');

  const Rectangle overlay{
      input.x + border + padding, input.y + border,
      std::min(static_cast<float>(star_count) * star_advance, mask_width),
      input.height - 2.0f * border};
  DrawRectangleRec(overlay, Fade(background, 0.85f));

  // Match raygui's vertically centered text position so the mask lines up with
  // the hidden password text and its caret.
  const float star_y = static_cast<float>(static_cast<int>(
      overlay.y + (overlay.height - font_size) / 2.0f +
      static_cast<float>(static_cast<int>(overlay.height) % 2)));
  const Vector2 star_pos{static_cast<float>(static_cast<int>(overlay.x)),
                         star_y};
  const Color star_color = GetColor(GuiGetStyle(TEXTBOX, TEXT_COLOR_NORMAL));

  // Blur the asterisks by stamping them at several offsets: the accumulated
  // low-alpha copies soften their silhouette into a frosted glow.
  constexpr Vector2 kBlurOffsets[] = {
      {-4.0f, 0.0f}, {-3.0f, -2.0f}, {-3.0f, 2.0f}, {-2.0f, -3.0f},
      {-2.0f, 3.0f}, {-1.0f, -4.0f}, {-1.0f, 4.0f}, {0.0f, -4.0f},
      {0.0f, 4.0f},  {1.0f, -4.0f},  {1.0f, 4.0f},  {2.0f, -3.0f},
      {2.0f, 3.0f},  {3.0f, -2.0f},  {3.0f, 2.0f},  {4.0f, 0.0f},
  };

  BeginScissorMode(static_cast<int>(overlay.x), static_cast<int>(overlay.y),
                   static_cast<int>(overlay.width),
                   static_cast<int>(overlay.height));
  for (const Vector2 &offset : kBlurOffsets) {
    DrawTextEx(font, stars.c_str(),
               {star_pos.x + offset.x, star_pos.y + offset.y}, font_size,
               spacing, Fade(star_color, 0.06f));
  }
  DrawTextEx(font, stars.c_str(), star_pos, font_size, spacing,
             Fade(star_color, 0.9f));
  EndScissorMode();
}

} // namespace

struct UiSession::Impl {
  Font font{};
  Color accent{};
  float screen_width = 0.0f;
  float screen_height = 0.0f;
  bool ready = false;
  bool font_loaded = false;
  UiSettings settings{};
};

UiSession::UiSession(UiSettings settings) : impl_(std::make_unique<Impl>()) {
  impl_->settings = settings;
  // Resolve the theme before the window exists: asking the desktop can take a
  // moment, and the dialog must not flash unthemed while it answers.
  const Theme theme = resolve_theme(impl_->settings.theme);
  SPDLOG_TRACE("ui theme: {}", theme_text(theme));

  SetConfigFlags(FLAG_WINDOW_UNDECORATED | FLAG_VSYNC_HINT | FLAG_MSAA_4X_HINT |
                 FLAG_WINDOW_HIGHDPI);
  InitWindow(800, 600, PROJECT_NAME);

  if (!IsWindowReady()) {
    std::cerr << "ERROR: Failed to initialize window" << std::endl;
    return;
  }

  const int mon = GetCurrentMonitor();
  impl_->screen_width = static_cast<float>(GetMonitorWidth(mon));
  impl_->screen_height = static_cast<float>(GetMonitorHeight(mon));

  SetWindowPosition(0, 0);
  SetWindowSize(static_cast<int>(impl_->screen_width),
                static_cast<int>(impl_->screen_height));

  SetTargetFPS(60);
  SetWindowTitle(PROJECT_NAME);

  constexpr int kFontBaseSize = 96;
  constexpr int kFontGlyphCount = 224;
  int codepoints[kFontGlyphCount];
  for (int i = 0; i < kFontGlyphCount; i++) {
    codepoints[i] = 32 + i;
  }
  impl_->font = LoadFontFromMemory(".ttf", HACK_REGULAR_TTF,
                                   static_cast<int>(HACK_REGULAR_TTF_SIZE),
                                   kFontBaseSize, codepoints, kFontGlyphCount);
  SetTextureFilter(impl_->font.texture, TEXTURE_FILTER_BILINEAR);
  GenTextureMipmaps(&impl_->font.texture);
  SetTextureFilter(impl_->font.texture, TEXTURE_FILTER_TRILINEAR);
  impl_->font_loaded = true;

  Vector2 dpiScale = GetWindowScaleDPI();
  float uiScale = dpiScale.x;

  // The first raygui style call loads its default style, which would replace
  // a font set before it; apply the theme first so the dialog font survives.
  apply_theme(theme);
  impl_->accent = theme_accent(theme);

  GuiSetFont(impl_->font);
  GuiSetStyle(DEFAULT, TEXT_SIZE, (int)(24 * uiScale));
  GuiSetStyle(DEFAULT, TEXT_PADDING, 12);

  impl_->ready = true;
}

UiSession::~UiSession() {
  if (!impl_) {
    return;
  }
  if (impl_->font_loaded) {
    UnloadFont(impl_->font);
    impl_->font_loaded = false;
  }
  if (IsWindowReady()) {
    CloseWindow();
  }
}

UiSession::UiSession(UiSession &&) noexcept = default;
UiSession &UiSession::operator=(UiSession &&) noexcept = default;

void UiSession::silence_trace_logs() { SetTraceLogLevel(LOG_NONE); }

void UiSession::install_log_callback() {
  SetTraceLogCallback(raylib_log_callback);
}

void UiSession::install_debug_callback() {
  SetTraceLogCallback(raylib_debug_callback);
}

bool UiSession::ready() const noexcept { return impl_ && impl_->ready; }

std::optional<SecureString>
UiSession::prompt_password(const PromptOptions &options) {
  if (!ready()) {
    return std::nullopt;
  }

  Shader sdfShader = LoadShaderFromMemory(NULL, SHADER_SDF);

  SecureArray<256> password_buf;
  bool reveal_password = false;
  // GuiTextBox only takes keystrokes while edit mode is on. Start there so
  // the passphrase field has the caret as soon as the dialog opens.
  bool edit_mode = true;
  int result = 0; // 0 = open, 1 = OK, -1 = Cancel/timeout/window close
  const double start = GetTime();

  const Rectangle box{impl_->screen_width / 2 - kPassphraseWidth / 2,
                      impl_->screen_height / 2 - kPassphraseHeight / 2,
                      kPassphraseWidth, kPassphraseHeight};
  const PasswordPromptLayout layout =
      password_prompt_layout(box, options.message.c_str());
  const float panel_border = GuiGetStyle(DEFAULT, BORDER_WIDTH);
  const float content_width = layout.message.width - 2.0f * panel_border -
                              GuiGetStyle(LISTVIEW, SCROLLBAR_WIDTH);
  const float label_inset =
      GuiGetStyle(LABEL, TEXT_PADDING) + GuiGetStyle(LABEL, BORDER_WIDTH);
  const int previous_text_size = GuiGetStyle(DEFAULT, TEXT_SIZE);
  const int label_text_size = std::max(1, previous_text_size * 5 / 6);
  const float content_height =
      wrapped_text_height(options.message, content_width - 2.0f * label_inset,
                          impl_->font, label_text_size) +
      2.0f * label_inset;
  Vector2 scroll{0.0f, panel_border};

  // The undecorated window can open behind the caller. Pull it forward so
  // those first keystrokes reach the focused passphrase field.
  SetWindowFocused();

  while (!WindowShouldClose() && result == 0 && !SignalGuard::received()) {
    if (options.timeout_seconds > 0 &&
        (GetTime() - start) > static_cast<double>(options.timeout_seconds)) {
      result = -1;
      break;
    }

    BeginDrawing();
    ClearBackground(GetColor(GuiGetStyle(DEFAULT, BACKGROUND_COLOR)));

    BeginShaderMode(sdfShader);
    if (impl_->settings.project_tag) {
      DrawTextEx(impl_->font, PROJECT_TAG, {40.0f, 40.0f}, 48.0f, 1.0f,
                 impl_->accent);
    }
    if (impl_->settings.fps) {
      DrawFPS(static_cast<int>(impl_->screen_width) - 120, 20);
    }

    // GuiTextInputBox() reveals the raw password while it is being edited, so
    // draw the dialog here with a hidden text field and an overlay instead.
    if (GuiWindowBox(box, options.title.c_str()) != 0) {
      result = -1;
    }

    if (layout.message.width > 0.0f) {
      const int previous_alignment = GuiGetStyle(LABEL, TEXT_ALIGNMENT);
      const int previous_vertical =
          GuiGetStyle(DEFAULT, TEXT_ALIGNMENT_VERTICAL);
      const int previous_wrap = GuiGetStyle(DEFAULT, TEXT_WRAP_MODE);
      Rectangle view{};
      GuiScrollPanel(layout.message, nullptr,
                     {0, 0, content_width, content_height}, &scroll, &view);
      GuiSetStyle(LABEL, TEXT_ALIGNMENT, TEXT_ALIGN_LEFT);
      GuiSetStyle(DEFAULT, TEXT_SIZE, label_text_size);
      GuiSetStyle(DEFAULT, TEXT_ALIGNMENT_VERTICAL, TEXT_ALIGN_TOP);
      GuiSetStyle(DEFAULT, TEXT_WRAP_MODE, TEXT_WRAP_WORD);
      BeginScissorMode(static_cast<int>(view.x), static_cast<int>(view.y),
                       static_cast<int>(view.width),
                       static_cast<int>(view.height));
      GuiLabel(
          {view.x, layout.message.y + scroll.y, content_width, content_height},
          options.message.c_str());
      EndScissorMode();
      GuiSetStyle(DEFAULT, TEXT_WRAP_MODE, previous_wrap);
      GuiSetStyle(DEFAULT, TEXT_ALIGNMENT_VERTICAL, previous_vertical);
      GuiSetStyle(DEFAULT, TEXT_SIZE, previous_text_size);
      GuiSetStyle(LABEL, TEXT_ALIGNMENT, previous_alignment);
    }

    const int previous_text_alignment = GuiGetStyle(TEXTBOX, TEXT_ALIGNMENT);
    GuiSetStyle(TEXTBOX, TEXT_ALIGNMENT, TEXT_ALIGN_LEFT);

    // Prevent plaintext from being drawn outside the overlay at any font size.
    constexpr int text_colors[] = {TEXT_COLOR_NORMAL, TEXT_COLOR_FOCUSED,
                                   TEXT_COLOR_PRESSED, TEXT_COLOR_DISABLED};
    int previous_text_colors[4];
    if (!reveal_password) {
      for (int i = 0; i < 4; ++i) {
        previous_text_colors[i] = GuiGetStyle(TEXTBOX, text_colors[i]);
        GuiSetStyle(TEXTBOX, text_colors[i], 0);
      }
    }

    if (GuiTextBox(layout.input, password_buf.data(), password_buf.size(),
                   edit_mode)) {
      edit_mode = !edit_mode;
    }

    if (!reveal_password) {
      for (int i = 0; i < 4; ++i) {
        GuiSetStyle(TEXTBOX, text_colors[i], previous_text_colors[i]);
      }
      const Color background =
          edit_mode ? GetColor(GuiGetStyle(TEXTBOX, BASE_COLOR_PRESSED))
                    : GetColor(GuiGetStyle(DEFAULT, BACKGROUND_COLOR));
      draw_password_overlay(layout.input, password_buf.data(), background,
                            impl_->font);
    }

    GuiSetStyle(TEXTBOX, TEXT_ALIGNMENT, previous_text_alignment);

    GuiToggle(layout.reveal,
              reveal_password ? GuiIconText(ICON_EYE_ON, NULL)
                              : GuiIconText(ICON_EYE_OFF, NULL),
              &reveal_password);

    if (GuiButton(layout.continue_button, "Continue")) {
      result = 1;
    }
    if (GuiButton(layout.cancel_button, "Cancel")) {
      result = -1;
    }

    EndShaderMode();
    EndDrawing();
  }

  UnloadShader(sdfShader);

  if (result != 1) {
    return std::nullopt;
  }

  SecureString out;
  secure_reserve(out);
  out.assign(password_buf.data());
  return out;
}

bool UiSession::confirm(const ConfirmationOptions &options) {
  if (!ready()) {
    return false;
  }

  Shader sdfShader = LoadShaderFromMemory(NULL, SHADER_SDF);
  int result = 0; // 0 = open, 1 = accept, -1 = reject/close

  const Rectangle box{impl_->screen_width / 2.0f - 390.0f,
                      impl_->screen_height / 2.0f - 250.0f, 780.0f, 500.0f};
  const ConfirmationPromptLayout layout = confirmation_prompt_layout(box);
  const float panel_border = GuiGetStyle(DEFAULT, BORDER_WIDTH);
  const float content_width = layout.message.width - 2.0f * panel_border -
                              GuiGetStyle(LISTVIEW, SCROLLBAR_WIDTH);
  const float label_inset =
      GuiGetStyle(LABEL, TEXT_PADDING) + GuiGetStyle(LABEL, BORDER_WIDTH);
  const int previous_text_size = GuiGetStyle(DEFAULT, TEXT_SIZE);
  const int label_text_size = std::max(1, previous_text_size * 5 / 6);
  const float content_height =
      wrapped_text_height(options.message, content_width - 2.0f * label_inset,
                          impl_->font, label_text_size) +
      2.0f * label_inset;
  Vector2 scroll{0.0f, panel_border};

  SetWindowFocused();

  while (!WindowShouldClose() && result == 0 && !SignalGuard::received()) {
    BeginDrawing();
    ClearBackground(GetColor(GuiGetStyle(DEFAULT, BACKGROUND_COLOR)));

    BeginShaderMode(sdfShader);
    if (impl_->settings.project_tag) {
      DrawTextEx(impl_->font, PROJECT_TAG, {40.0f, 40.0f}, 48.0f, 1.0f,
                 impl_->accent);
    }
    if (impl_->settings.fps) {
      DrawFPS(static_cast<int>(impl_->screen_width) - 120, 20);
    }

    if (GuiWindowBox(box, options.title.c_str()) != 0) {
      result = -1;
    }

    const int previous_alignment = GuiGetStyle(LABEL, TEXT_ALIGNMENT);
    const int previous_vertical = GuiGetStyle(DEFAULT, TEXT_ALIGNMENT_VERTICAL);
    const int previous_wrap = GuiGetStyle(DEFAULT, TEXT_WRAP_MODE);
    Rectangle view{};
    GuiScrollPanel(layout.message, nullptr,
                   {0, 0, content_width, content_height}, &scroll, &view);
    GuiSetStyle(LABEL, TEXT_ALIGNMENT, TEXT_ALIGN_LEFT);
    GuiSetStyle(DEFAULT, TEXT_SIZE, label_text_size);
    GuiSetStyle(DEFAULT, TEXT_ALIGNMENT_VERTICAL, TEXT_ALIGN_TOP);
    GuiSetStyle(DEFAULT, TEXT_WRAP_MODE, TEXT_WRAP_WORD);
    BeginScissorMode(static_cast<int>(view.x), static_cast<int>(view.y),
                     static_cast<int>(view.width),
                     static_cast<int>(view.height));
    GuiLabel(
        {view.x, layout.message.y + scroll.y, content_width, content_height},
        options.message.c_str());
    EndScissorMode();
    GuiLabel(layout.detail, options.detail.c_str());
    GuiSetStyle(DEFAULT, TEXT_WRAP_MODE, previous_wrap);
    GuiSetStyle(DEFAULT, TEXT_ALIGNMENT_VERTICAL, previous_vertical);
    GuiSetStyle(DEFAULT, TEXT_SIZE, previous_text_size);
    GuiSetStyle(LABEL, TEXT_ALIGNMENT, previous_alignment);

    if (result == 0) {
      if (GuiButton(layout.reject_button, "Reject") != 0) {
        result = -1;
      }
      if (result == 0 && GuiButton(layout.accept_button, "Trust host") != 0) {
        result = 1;
      }
    }

    EndShaderMode();
    EndDrawing();
  }

  UnloadShader(sdfShader);
  return result == 1;
}

} // namespace methuselah
