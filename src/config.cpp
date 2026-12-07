#include "methuselah/config.hpp"
#include "methuselah/text_util.hpp"

#include <boost/algorithm/string/trim.hpp>
#include <boost/property_tree/ini_parser.hpp>
#include <boost/property_tree/ptree.hpp>
#include <fstream>
#include <iterator>
#include <sstream>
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
  using boost::property_tree::ini_parser::ini_parser_error;
  std::ifstream input(path);
  if (!input) {
    throw ini_parser_error("cannot open file", path.string(), 0);
  }
  const std::string contents((std::istreambuf_iterator<char>(input)),
                             std::istreambuf_iterator<char>());
  try {
    return parse(contents);
  } catch (const ini_parser_error &ex) {
    throw ini_parser_error(ex.message(), path.string(), ex.line());
  }
}

Config Config::parse(std::string_view contents) {
  boost::property_tree::ptree pt;
  std::istringstream input{std::string(contents)};
  boost::property_tree::ini_parser::read_ini(input, pt);

  Config config;
  const auto add_section = [&](const std::string &host,
                               const boost::property_tree::ptree &subtree) {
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
      return;
    }
    config.entries_.push_back(
        {host, subtree.get<std::string>("gpgfile", ""), subtree.empty()});
  };

  // Boost drops empty sections, and a top-level key with an empty value
  // looks just like one in the tree. Use the validated headers for section
  // identity and order, and the tree for their values.
  const boost::property_tree::ptree empty;
  std::optional<std::string> section;
  bool has_keys = false;
  const auto flush = [&] {
    if (section) {
      add_section(*section, has_keys ? pt.find(*section)->second : empty);
    }
  };
  while (!contents.empty()) {
    std::string line(strutil::next_line(contents));
    boost::trim(line, input.getloc());
    if (line.empty() || line.front() == ';' || line.front() == '#') {
      continue;
    }
    if (line.front() == '[') {
      flush();
      section =
          boost::trim_copy(line.substr(1, line.find(']') - 1), input.getloc());
      has_keys = false;
    } else if (section) {
      has_keys = true;
    }
  }
  flush();
  return config;
}

std::optional<std::string>
Config::gpg_file_for(std::string_view section) const {
  for (const auto &entry : entries_) {
    // ASCII-only folding: boost::algorithm::iequals follows the global
    // locale, so what counts as the same section would depend on the
    // environment.
    if (!entry.empty_section &&
        strutil::ascii_iequals(entry.section, section)) {
      if (entry.gpg_file.empty()) {
        return std::nullopt;
      }
      return entry.gpg_file;
    }
  }
  return std::nullopt;
}

} // namespace methuselah
