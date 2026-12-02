#include "methuselah/assuan_text.hpp"

#include <string>

namespace methuselah {

std::string decode_assuan_text(const char *line) {
  std::string decoded;
  if (line == nullptr) {
    return decoded;
  }
  const auto hex_value = [](char c) {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'A' && c <= 'F') {
      return c - 'A' + 10;
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    return -1;
  };
  for (const char *p = line; *p != '\0'; ++p) {
    if (*p == '%' && p[1] != '\0' && p[2] != '\0') {
      const int high = hex_value(p[1]);
      const int low = hex_value(p[2]);
      if (high >= 0 && low >= 0 && (high != 0 || low != 0)) {
        decoded.push_back(static_cast<char>((high << 4) | low));
        p += 2;
        continue;
      }
    }
    decoded.push_back(*p);
  }
  return decoded;
}

} // namespace methuselah
