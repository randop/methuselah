#include "methuselah/config.hpp"

#include "methuselah/text_util.hpp"

#include <boost/property_tree/ini_parser.hpp>
#include <boost/property_tree/ptree.hpp>

#include <stdexcept>
#include <string>

namespace methuselah {
namespace {

constexpr std::string_view kUiSection = "ui";

// Reads an on/off value. A value that is not clearly one or the other is an
// error rather than a silent "off": a typo must not hide what was asked for.
bool parse_flag(std::string_view key, std::string_view raw) {
  const std::string value = strutil::ascii_lower(strutil::trim(raw));
  if (value == "true" || value == "yes" || value == "on" || value == "1") {
    return true;
  }
  if (value == "false" || value == "no" || value == "off" || value == "0") {
    return false;
  }
  throw ConfigValueError("[" + std::string(kUiSection) + "] " +
                         std::string(key) +
                         " must be true, yes, on, 1, false, no, off or 0");
}

// Reads the dialog color scheme. Only the three named schemes are accepted:
// silently falling back would hide a typo and show a theme the user did not
// ask for.
Theme parse_theme(std::string_view raw) {
  const std::string value = strutil::ascii_lower(strutil::trim(raw));
  if (value == "auto") {
    return Theme::automatic;
  }
  if (value == "light") {
    return Theme::light;
  }
  if (value == "dark") {
    return Theme::dark;
  }
  throw ConfigValueError("[" + std::string(kUiSection) +
                         "] theme must be auto, light or dark");
}

// Whether the loader reads `key` in a section. Anything else is kept as an
// ignored key so that `methuselah doctor` can point at a likely typo.
bool is_known_key(bool ui_section, std::string_view key) {
  if (ui_section) {
    return key == "fps" || key == "project_tag" || key == "theme";
  }
  return key == "gpgfile";
}

} // namespace

Config Config::load(const std::filesystem::path &path) {
  boost::property_tree::ptree pt;
  boost::property_tree::ini_parser::read_ini(path.string(), pt);

  Config config;
  for (const auto &[host, subtree] : pt) {
    // `[ui]` holds settings, not a host, so it never maps to a gpg file.
    const bool ui = strutil::ascii_iequals(host, kUiSection);
    for (const auto &item : subtree) {
      const auto &key = item.first;
      if (!is_known_key(ui, key)) {
        config.ignored_keys_.push_back({host, key});
      }
    }
    if (ui) {
      if (const auto fps = subtree.get_optional<std::string>("fps")) {
        config.ui_.fps = parse_flag("fps", *fps);
      }
      if (const auto tag = subtree.get_optional<std::string>("project_tag")) {
        config.ui_.project_tag = parse_flag("project_tag", *tag);
      }
      if (const auto theme = subtree.get_optional<std::string>("theme")) {
        config.ui_.theme = parse_theme(*theme);
      }
      continue;
    }
    config.entries_.push_back({host, subtree.get<std::string>("gpgfile", "")});
  }
  return config;
}

std::optional<std::string>
Config::gpg_file_for(std::string_view section) const {
  for (const auto &[name, gpgfile] : entries_) {
    // ASCII-only folding: boost::algorithm::iequals follows the global
    // locale, so what counts as the same section would depend on the
    // environment.
    if (strutil::ascii_iequals(name, section)) {
      if (gpgfile.empty()) {
        return std::nullopt;
      }
      return gpgfile;
    }
  }
  return std::nullopt;
}

} // namespace methuselah
