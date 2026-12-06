#include "config.h"

#include "methuselah/application.hpp"

#include "methuselah/doctor.hpp"
#include "methuselah/instance_lock.hpp"
#include "methuselah/logging.hpp"
#include "methuselah/macro.hpp"
#include "methuselah/macros.hpp"
#include "methuselah/security.hpp"
#include "methuselah/signal_guard.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <string_view>

namespace methuselah {
namespace {

// One row per macro: how it is selected (--macro=<name>), how it takes the
// instance lock, and what runs it.
struct MacroSpec {
  Macro macro;
  std::string_view name;
  // Credential helper callers queue behind each other and must never get an
  // empty "success"; the GUI macros keep the single-instance behaviour.
  bool credential_helper;
  int (*run)(int argc, char **argv, const Security &);
};

constexpr auto kMacros = std::to_array<MacroSpec>({
    {Macro::Gpg, "gpg", false, &run_gpg_macro},
    {Macro::Git, "git", false, &run_git_macro},
    {Macro::Dummy, "dummy", false, &run_dummy_macro},
    {Macro::Ssh, "ssh", false, &run_ssh_macro},
    {Macro::Aws, "aws", true, &run_aws_macro},
    {Macro::Docker, "docker", true, &run_docker_macro},
});

const MacroSpec *find_macro(Macro macro) {
  const auto it =
      std::find_if(kMacros.begin(), kMacros.end(),
                   [macro](const auto &m) { return m.macro == macro; });
  return it == kMacros.end() ? nullptr : &*it;
}

// nullptr when argv names no known macro.
const MacroSpec *parse_macro(int argc, char **argv) {
  // Docker runs an external credential helper by name, without a --macro
  // argument. A symlink or copy installed as docker-credential-methuselah is
  // the Docker macro.
  if (argc >= 1) {
    const std::string_view program{argv[0]};
    if (program == "docker-credential-methuselah" ||
        program.ends_with("/docker-credential-methuselah")) {
      SPDLOG_TRACE("macro: docker (credential helper name)");
      return find_macro(Macro::Docker);
    }
  }

  constexpr std::string_view kFlagPrefix = "--macro=";
  if (argc < 2) {
    return nullptr;
  }
  const std::string_view flag{argv[1]};
  if (!flag.starts_with(kFlagPrefix)) {
    return nullptr;
  }
  const std::string_view name = flag.substr(kFlagPrefix.size());
  const auto it =
      std::find_if(kMacros.begin(), kMacros.end(),
                   [name](const auto &m) { return m.name == name; });
  if (it == kMacros.end()) {
    return nullptr;
  }
  SPDLOG_TRACE("macro: {}", it->name);
  return &*it;
}

} // namespace

int Application::run(int argc, char **argv) {
  if (argc >= 2 && std::string_view{argv[1]} == "--version") {
    version();
    return EXIT_SUCCESS;
  }

  // The doctor is a read-only diagnostic command, not a credential helper. It
  // must not wait for or replace a running helper's single-instance lock.
  if (argc >= 2 && std::string_view{argv[1]} == "doctor") {
    return run_doctor(std::cout);
  }

  Logger logger;
  Security security;
  SignalGuard signals;

  const MacroSpec *macro = parse_macro(argc, argv);
  if (macro == nullptr) {
    std::cerr << "Error: unknown macro" << std::endl;
    return EXIT_FAILURE;
  }

  InstanceLock lock(macro->credential_helper
                        ? InstanceLock::Mode::wait
                        : InstanceLock::Mode::focus_existing);
  if (!lock.acquired()) {
    if (macro->credential_helper) {
      std::cerr << "Error: could not take the credential helper lock "
                   "(another request is still waiting for a passphrase)"
                << std::endl;
      return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
  }

  return macro->run(argc, argv, security);
}

void Application::version() {
  std::cout << PROJECT_NAME << " " << PROJECT_VERSION << std::endl;
}

} // namespace methuselah
