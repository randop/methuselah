#include "methuselah/cli_signer.hpp"

#include "methuselah/security.hpp"
#include "methuselah/text_util.hpp"

namespace methuselah {
namespace {

constexpr std::size_t kMaxFileBytes = 1U << 16;
constexpr std::size_t kSha1FingerprintLength = 40;
constexpr std::size_t kSha256FingerprintLength = 64;

} // namespace

bool CliSigner::is_fingerprint(std::string_view text) {
  return (text.size() == kSha1FingerprintLength ||
          text.size() == kSha256FingerprintLength) &&
         strutil::is_hex(text);
}

CliSigner::Lookup CliSigner::load_policy(const std::filesystem::path &file,
                                         std::string_view key,
                                         const Messages &messages, Parser parse,
                                         Finder find) {
  const TrustedFileContent policy =
      Security::read_trusted_file(file, kMaxFileBytes);
  if (policy.status == TrustedFileContent::Status::absent) {
    return unrestricted(); // no policy file: no signature required
  }
  if (const auto *failure = messages.file.failure(policy.status)) {
    return {boost::system::in_place_error,
            Failure{failure->result, failure->reason}};
  }

  const auto entries = parse(policy.data);
  if (!entries) {
    return {boost::system::in_place_error,
            Failure{messages.malformed.result, messages.malformed.reason}};
  }
  return find(*entries, key);
}

} // namespace methuselah
