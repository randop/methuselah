#include "methuselah/assuan_text.hpp"

#include <cstdio>
#include <cstdlib>
#include <string_view>

int main() {
  const struct {
    const char *input;
    std::string_view expected;
  } cases[] = {
      {"%00Start%00%0Amiddle%00", "%00Start%00\nmiddle%00"},
      {"first%0Asecond%3a%20%25", "first\nsecond: %"},
      {"invalid %0G trailing %0", "invalid %0G trailing %0"},
      {nullptr, ""},
  };

  for (const auto &[input, expected] : cases) {
    if (methuselah::decode_assuan_text(input) != expected) {
      std::fprintf(stderr, "Unexpected decoded text for %s\n",
                   input ? input : "(null)");
      return EXIT_FAILURE;
    }
  }
  return EXIT_SUCCESS;
}
