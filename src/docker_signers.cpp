#include "methuselah/docker_signers.hpp"

#include "methuselah/docker_credentials.hpp"
#include "methuselah/security.hpp"
#include "methuselah/text_util.hpp"

#include <boost/container/flat_set.hpp>

#include <algorithm>
#include <string>

namespace methuselah {

std::filesystem::path DockerSigners::default_file() {
  return "/etc/methuselah/docker-signers";
}

std::optional<DockerSigners::Entries>
DockerSigners::parse(std::string_view text) {
  // A server can be spelled several ways, and one entry covers all of them.
  // Two entries that overlap would make the required key depend on lookup
  // order, so reject the policy instead of guessing.
  boost::container::flat_set<std::string> claimed;
  return parse_entries(text, [&claimed](std::string_view server) {
    if (!valid_docker_server(server)) {
      return false;
    }
    // Fold before expanding so one entry's aliases are deduplicated by case.
    const auto aliases = docker_server_aliases(strutil::ascii_lower(server));
    for (const auto &alias : aliases) {
      if (!claimed.insert(alias).second) {
        return false;
      }
    }
    return true;
  });
}

DockerSigners::Lookup DockerSigners::find(const Entries &entries,
                                          std::string_view server) {
  const auto aliases = docker_server_aliases(strutil::ascii_lower(server));
  for (const auto &[name, fingerprint] : entries) {
    const auto policy_aliases =
        docker_server_aliases(strutil::ascii_lower(name));
    if (std::any_of(policy_aliases.begin(), policy_aliases.end(),
                    [&](const auto &alias) {
                      return std::find(aliases.begin(), aliases.end(), alias) !=
                             aliases.end();
                    })) {
      return required_signer(fingerprint);
    }
  }
  return unrestricted();
}

DockerSigners::Lookup DockerSigners::load(const std::filesystem::path &file,
                                          std::string_view server) {
  static constexpr Messages kMessages{
      .file = {.cannot_inspect = {std::errc::io_error,
                                  "cannot inspect Docker signer policy"},
               .untrusted = {std::errc::io_error,
                             "Docker signer policy is not root-owned"},
               .cannot_open = {std::errc::io_error,
                               "cannot open Docker signer policy"},
               .cannot_read = {std::errc::io_error,
                               "cannot read Docker signer policy"},
               .too_large = {std::errc::io_error,
                             "Docker signer policy is too large"}},
      .malformed = {std::errc::io_error, "Docker signer policy is malformed"},
  };
  return load_policy(file, server, kMessages, &parse, &find);
}

} // namespace methuselah
