#include "methuselah/path.hpp"

#include <cstddef>
#include <pwd.h>
#include <stdexcept>
#include <unistd.h>
#include <utility>

namespace methuselah {
namespace fs = std::filesystem;

namespace {

// Characters that continue a shell variable name: "$HOMEDIR" is a different
// variable from "$HOME", so it must not be expanded.
bool continues_variable_name(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '_';
}

} // namespace

fs::path home_path() {
  if (struct passwd *pw = getpwuid(getuid()); pw && pw->pw_dir) {
    return fs::path(pw->pw_dir);
  }
  throw std::runtime_error("Failed to get home directory");
}

fs::path resolve_path(std::string path, bool canonicalize) {
  const fs::path home = home_path();

  if (path.starts_with("~/")) {
    path.replace(0, 1, home.string());
  } else if (path == "~") {
    return home;
  }

  std::size_t pos = 0;
  while ((pos = path.find("$HOME", pos)) != std::string::npos) {
    if (pos + 5 < path.size() && continues_variable_name(path[pos + 5])) {
      pos += 5; // $HOMEDIR and friends are other variables: leave them alone
      continue;
    }
    path.replace(pos, 5, home.string());
    pos += home.string().length();
  }

  pos = 0;
  while ((pos = path.find("${HOME}", pos)) != std::string::npos) {
    path.replace(pos, 7, home.string());
    pos += home.string().length();
  }

  fs::path p(std::move(path));

  if (p.is_relative()) {
    p = fs::absolute(p);
  }

  return canonicalize ? fs::weakly_canonical(p) : p;
}

} // namespace methuselah
