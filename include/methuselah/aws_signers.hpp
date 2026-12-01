#pragma once

#include "methuselah/cli_signer.hpp"

#include <filesystem>
#include <optional>
#include <string_view>

namespace methuselah {

// Root-owned policy naming the OpenPGP key that must have signed each AWS
// profile's credential file (/etc/methuselah/aws-signers). The file format and
// trust rules are CliSigner's; the <key> here is an AWS profile name, and
// profiles are matched by exact name. A duplicate profile makes the file
// malformed.
class AwsSigners final : public CliSigner {
public:
  [[nodiscard]] static std::filesystem::path default_file();

  [[nodiscard]] static bool valid_profile_name(std::string_view name);

  // Reads and checks `file`, then looks `profile` up.
  [[nodiscard]] static Lookup load(const std::filesystem::path &file,
                                   std::string_view profile);

  // Pure helpers, exposed for unit tests. nullopt: malformed or duplicate.
  [[nodiscard]] static std::optional<Entries> parse(std::string_view text);
  [[nodiscard]] static Lookup find(const Entries &entries,
                                   std::string_view profile);
};

} // namespace methuselah
