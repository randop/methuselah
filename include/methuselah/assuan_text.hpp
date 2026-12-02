#pragma once

#include <string>

namespace methuselah {

// gpg-agent percent-escapes newlines and other control characters in the
// strings it sends, as the Assuan protocol is line based. Decode them before
// showing the text. Keep malformed escapes and %00 literal so the dialog's
// C string APIs can display everything after %00.
[[nodiscard]] std::string decode_assuan_text(const char *line);

} // namespace methuselah
