#include "config.h"

#include "methuselah/credential_flow.hpp"

#include "methuselah/macro_common.hpp"
#include "methuselah/process_info.hpp"
#include "methuselah/ui_session.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace methuselah {
namespace {

// Longest a passphrase prompt may stay open in total. Waiting callers give up
// after InstanceLock's longer limit, so an abandoned dialog cannot wedge them.
constexpr int kUnlockBudgetSeconds = 120;

// Anyone who can replace the encrypted file can encrypt their own keys to the
// user's public key and make the CLI talk to their account instead.
bool credential_file_is_private(int fd) {
  struct stat info{};
  return ::fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
         info.st_uid == ::getuid() && (info.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

} // namespace

bool verify_output_channel(const CredentialFlow &flow, pid_t caller) {
  const std::string macro(flow.macro);
  return caller_verified(macro.c_str(),
                         flow.verify_output_channel(caller, STDOUT_FILENO));
}

namespace credential_flow_detail {

UniqueFd open_private_file(const std::filesystem::path &path) {
  UniqueFd file(
      ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
  if (!credential_file_is_private(file.get()) ||
      ::fcntl(file.get(), F_SETFL, 0) == -1) {
    std::cerr << "Error: " << path.string()
              << " must be a regular file owned by you and not writable by "
                 "group or others"
              << std::endl;
    return UniqueFd{};
  }
  return file;
}

std::optional<DecryptResult> unlock(int fd, const std::filesystem::path &file,
                                    std::string_view required_signer,
                                    std::string_view title) {
  GpgDecryptor decryptor;
  auto remembered = decryptor.decrypt_fd(fd, SecureString{}, required_signer);
  if (remembered.ok()) {
    return remembered;
  }
  if (remembered.not_signed()) {
    std::cerr << "ERROR: " << file << ": " << remembered.error() << std::endl;
    return std::nullopt;
  }

  UiSession::install_log_callback();
  UiSession ui(load_ui_settings());
  if (!ui.ready()) {
    return std::nullopt;
  }

  PromptOptions options;
  options.title = std::string(title);
  options.message = kDefaultMessage;

  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::seconds(kUnlockBudgetSeconds);
  while (!SignalGuard::received()) {
    const auto remaining = deadline - std::chrono::steady_clock::now();
    if (remaining <= std::chrono::steady_clock::duration::zero()) {
      break;
    }
    options.timeout_seconds = static_cast<int>(
        std::chrono::ceil<std::chrono::seconds>(remaining).count());
    std::optional<SecureString> password = ui.prompt_password(options);
    if (!password) {
      break;
    }
    // Wipe the passphrase as soon as decryption returns, or throws.
    auto result = [&] {
      const auto wipe = wipe_on_exit(*password);
      return decryptor.decrypt_fd(fd, *password, required_signer);
    }();
    if (result.ok()) {
      return result;
    }
    std::cerr << "ERROR: credential decryption issue on " << file << ": "
              << result.error() << std::endl;
    if (result.not_signed()) {
      break;
    }
  }
  return std::nullopt;
}

bool caller_still_trusted(const CredentialFlow &flow, pid_t caller,
                          const Security &security) {
  if (ProcessInfo::parent() != caller) {
    std::cerr << "Error: " << flow.macro
              << " caller changed while unlocking credentials" << std::endl;
    return false;
  }
  const std::string macro(flow.macro);
  return caller_verified(macro.c_str(),
                         (security.*flow.verify_caller)(caller)) &&
         verify_output_channel(flow, caller);
}

bool write_and_wipe(SecureString &json) {
  const auto wipe = wipe_on_exit(json);
  std::cout.flush();
  return secure_write(STDOUT_FILENO, json);
}

} // namespace credential_flow_detail
} // namespace methuselah
