#pragma once

#include "methuselah/failure.hpp"
#include "methuselah/security.hpp"
#include "methuselah/text_util.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace methuselah {

// Shared machinery for the root-owned policy files that name the OpenPGP key
// which must have signed each credential file of one CLI
// (/etc/methuselah/aws-signers, /etc/methuselah/docker-signers).
//
// Anyone who can write the encrypted file can encrypt keys of their own to
// the user's public key, but only the holder of the signing key can sign
// them. Because the policy lives in a root-owned file, the user's own
// processes cannot drop the requirement.
//
// File format, one entry per line, '#' comments and blank lines allowed:
//
//   <key> <fingerprint>      e.g.  prod 0123...(40 or 64 hex digits)
//
// An absent file, or a key without an entry, means no signature is required.
// A present file that is not root-owned, unreadable, too large, or malformed
// fails closed.
//
// A derived class decides what a <key> is (an AWS profile, a registry
// server), which keys may coexist, and how a request matches an entry; the
// file reading, trust checks, line parsing and fingerprint validation are
// here.
class CliSigner {
public:
  // What a signer policy asks of a key: the uppercase fingerprint that must
  // have signed it, empty when no signature is required; or, when the policy
  // cannot be used, the Failure (the lookup fails closed).
  using Lookup = Result<std::string>;

  // True when the lookup succeeded and a signature is required.
  [[nodiscard]] static bool required(const Lookup &lookup) noexcept {
    return lookup.has_value() && !lookup->empty();
  }
  // The required fingerprint; empty when none is required or the lookup failed.
  [[nodiscard]] static std::string fingerprint(const Lookup &lookup) {
    return lookup.has_value() ? *lookup : std::string{};
  }

  using Entries = std::vector<std::pair<std::string, std::string>>;

protected:
  CliSigner() = default;
  ~CliSigner() = default;

  // The wording of one CLI's signer policy failures. Every verdict is built
  // from a string literal, in a constexpr table.
  struct Messages {
    TrustedFileVerdicts file;
    SecurityVerdict malformed;
  };

  using Parser = std::optional<Entries> (*)(std::string_view text);
  using Finder = Lookup (*)(const Entries &entries, std::string_view key);

  // OpenPGP fingerprints: 40 hex digits (SHA-1, v4 keys) or 64 (SHA-256,
  // v5/v6 keys).
  [[nodiscard]] static bool is_fingerprint(std::string_view text);

  // No signature required for the key.
  [[nodiscard]] static Lookup unrestricted() { return Lookup(std::string{}); }
  // The key must be signed by `fingerprint` (uppercase).
  [[nodiscard]] static Lookup required_signer(std::string fingerprint) {
    return Lookup(std::move(fingerprint));
  }

  // Reads `file` under the root-owned trust rules, then looks `key` up with
  // `parse` and `find`. An absent file yields unrestricted().
  [[nodiscard]] static Lookup load_policy(const std::filesystem::path &file,
                                          std::string_view key,
                                          const Messages &messages,
                                          Parser parse, Finder find);

  // Parses the shared line format. `claim(key)` is called once per line, after
  // the fingerprint is validated, and returns false to reject the whole file:
  // it validates the key and may keep state to refuse duplicate or overlapping
  // keys. Returns nullopt when any line is malformed or rejected.
  template <typename Claim>
  [[nodiscard]] static std::optional<Entries>
  parse_entries(std::string_view text, Claim &&claim) {
    Entries entries;
    while (!text.empty()) {
      const std::string_view line = strutil::trim(strutil::next_line(text));
      if (line.empty() || line.front() == '#') {
        continue;
      }
      const auto space = line.find_first_of(" \t");
      if (space == std::string_view::npos) {
        return std::nullopt;
      }
      const std::string_view key = line.substr(0, space);
      const std::string_view fingerprint = strutil::trim(line.substr(space));
      if (!is_fingerprint(fingerprint) || !claim(key)) {
        return std::nullopt;
      }
      entries.emplace_back(std::string(key), strutil::ascii_upper(fingerprint));
    }
    return entries;
  }
};

} // namespace methuselah
