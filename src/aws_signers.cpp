#include "methuselah/aws_signers.hpp"

#include "methuselah/security.hpp"

#include <algorithm>
#include <cctype>

namespace methuselah {
namespace {

constexpr std::size_t kMaxProfileNameLength = 64;

} // namespace

std::filesystem::path AwsSigners::default_file() {
  return "/etc/methuselah/aws-signers";
}

bool AwsSigners::valid_profile_name(std::string_view name) {
  return !name.empty() && name.size() <= kMaxProfileNameLength &&
         std::all_of(name.begin(), name.end(), [](unsigned char c) {
           return std::isalnum(c) != 0 || c == '_' || c == '-' || c == '.' ||
                  c == '@';
         });
}

std::optional<AwsSigners::Entries> AwsSigners::parse(std::string_view text) {
  std::vector<std::string> seen;
  return parse_entries(text, [&seen](std::string_view profile) {
    if (!valid_profile_name(profile) ||
        std::find(seen.begin(), seen.end(), profile) != seen.end()) {
      return false;
    }
    seen.emplace_back(profile);
    return true;
  });
}

AwsSigners::Lookup AwsSigners::find(const Entries &entries,
                                    std::string_view profile) {
  for (const auto &[name, fingerprint] : entries) {
    if (name == profile) {
      return required_signer(fingerprint);
    }
  }
  return unrestricted();
}

AwsSigners::Lookup AwsSigners::load(const std::filesystem::path &file,
                                    std::string_view profile) {
  static constexpr Messages kMessages{
      .file = {.cannot_inspect = {std::errc::io_error,
                                  "cannot inspect AWS signer policy"},
               .untrusted = {std::errc::io_error,
                             "AWS signer policy is not root-owned"},
               .cannot_open = {std::errc::io_error,
                               "cannot open AWS signer policy"},
               .cannot_read = {std::errc::io_error,
                               "cannot read AWS signer policy"},
               .too_large = {std::errc::io_error,
                             "AWS signer policy is too large"}},
      .malformed = {std::errc::io_error, "AWS signer policy is malformed"},
  };
  return load_policy(file, profile, kMessages, &parse, &find);
}

} // namespace methuselah
