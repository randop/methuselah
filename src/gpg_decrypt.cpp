#include "methuselah/gpg_decrypt.hpp"

#include "methuselah/text_util.hpp"

#include <boost/scope/unique_resource.hpp>
#include <boost/system/result.hpp>

#include <cerrno>
#include <gpgme.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>

namespace methuselah {
namespace {

gpgme_error_t passphrase_callback(void *hook, const char * /*uid_hint*/,
                                  const char * /*passphrase_info*/,
                                  int /*prev_was_bad*/, int fd) {
  const auto *passphrase = static_cast<const SecureString *>(hook);
  SecureString with_newline;
  const auto wipe = wipe_on_exit(with_newline);
  secure_reserve(with_newline, passphrase->size() + 2);
  with_newline.assign(*passphrase);
  with_newline.push_back('\n');
  const char *ptr = with_newline.c_str();
  std::size_t remaining = with_newline.size();
  gpgme_error_t result = GPG_ERR_NO_ERROR;
  while (remaining > 0) {
    ssize_t written = write(fd, ptr, remaining);
    if (written < 0) {
      result = gpgme_error_from_errno(errno);
      break;
    }
    ptr += written;
    remaining -= static_cast<std::size_t>(written);
  }
  return result;
}

// gpgme hands out contexts and data buffers as opaque pointers, null meaning
// "none".
template <typename Handle> struct null_handle_traits {
  static Handle make_default() noexcept { return nullptr; }
  static bool is_allocated(Handle handle) noexcept { return handle != nullptr; }
};

struct ContextDeleter {
  void operator()(gpgme_ctx_t ctx) const noexcept { gpgme_release(ctx); }
};

struct DataDeleter {
  void operator()(gpgme_data_t data) const noexcept {
    gpgme_data_release(data);
  }
};

using GpgmeContext =
    boost::scope::unique_resource<gpgme_ctx_t, ContextDeleter,
                                  null_handle_traits<gpgme_ctx_t>>;
using GpgmeData =
    boost::scope::unique_resource<gpgme_data_t, DataDeleter,
                                  null_handle_traits<gpgme_data_t>>;

// A failed gpgme call. The type exists so boost::system::result can find a
// throw_exception_from_error() for it; callers check before dereferencing.
struct GpgmeError {
  gpgme_error_t code = GPG_ERR_NO_ERROR;
};

[[noreturn]] void throw_exception_from_error(const GpgmeError &error,
                                             const boost::source_location &) {
  throw std::runtime_error(gpgme_strerror(error.code));
}

template <typename Handle>
using GpgmeResult = boost::system::result<Handle, GpgmeError>;

// Runs a gpgme constructor, `make(&handle)`, and owns what it produced. A
// constructor that reports success but hands back nothing is an error too.
template <typename Handle, typename Make>
[[nodiscard]] GpgmeResult<Handle> acquire(Make &&make) {
  typename Handle::resource_type raw = nullptr;
  gpgme_error_t err = make(&raw);
  if (err == GPG_ERR_NO_ERROR && raw == nullptr) {
    err = gpgme_error(GPG_ERR_GENERAL);
  }
  if (err != GPG_ERR_NO_ERROR) {
    return {boost::system::in_place_error, GpgmeError{err}};
  }
  return Handle(raw);
}

bool same_fingerprint(const char *actual, std::string_view required) {
  return actual != nullptr && strutil::ascii_iequals(actual, required);
}

// True only when every signature on the message is good and at least one is
// made by `required` (the signing key itself or the primary key it belongs
// to). Trust in the key is not consulted: the caller pinned the fingerprint.
bool signed_by(gpgme_ctx_t ctx, std::string_view required) {
  const gpgme_verify_result_t verdict = gpgme_op_verify_result(ctx);
  if (verdict == nullptr || verdict->signatures == nullptr) {
    return false;
  }
  bool matched = false;
  for (gpgme_signature_t sig = verdict->signatures; sig != nullptr;
       sig = sig->next) {
    if (gpgme_err_code(sig->status) != GPG_ERR_NO_ERROR) {
      return false;
    }
    if (same_fingerprint(sig->fpr, required)) {
      matched = true;
      continue;
    }
    if (sig->fpr == nullptr) {
      continue;
    }
    // A signing subkey: compare its primary key. A separate context keeps the
    // verification result above intact.
    const auto lookup = acquire<GpgmeContext>(gpgme_new);
    gpgme_key_t key = nullptr;
    if (lookup &&
        gpgme_get_key(lookup->get(), sig->fpr, &key, 0) == GPG_ERR_NO_ERROR &&
        key != nullptr) {
      if (key->subkeys != nullptr &&
          same_fingerprint(key->subkeys->fpr, required)) {
        matched = true;
      }
      gpgme_key_unref(key);
    }
  }
  return matched;
}

template <typename OpenCipher>
DecryptResult decrypt(const SecureString &passphrase, OpenCipher open_cipher,
                      std::string_view required_signer = {}) {
  DecryptResult result;

  gpgme_check_version(nullptr);

  const auto ctx_result = acquire<GpgmeContext>(gpgme_new);
  if (!ctx_result) {
    result.set_error(gpgme_strerror(ctx_result.error().code));
    return result;
  }
  const gpgme_ctx_t ctx = ctx_result->get();

  gpgme_set_protocol(ctx, GPGME_PROTOCOL_OpenPGP);
  gpgme_set_armor(ctx, 0);
  gpgme_set_pinentry_mode(ctx, GPGME_PINENTRY_MODE_LOOPBACK);
  gpgme_set_passphrase_cb(ctx, passphrase_callback,
                          const_cast<SecureString *>(&passphrase));

  const auto cipher_result = open_cipher();
  if (!cipher_result) {
    result.set_error(gpgme_strerror(cipher_result.error().code));
    return result;
  }
  const gpgme_data_t cipher = cipher_result->get();

  const auto plain_result = acquire<GpgmeData>(gpgme_data_new);
  if (!plain_result) {
    result.set_error(gpgme_strerror(plain_result.error().code));
    return result;
  }
  const gpgme_data_t plain = plain_result->get();

  const bool verify = !required_signer.empty();
  const gpgme_error_t err = verify ? gpgme_op_decrypt_verify(ctx, cipher, plain)
                                   : gpgme_op_decrypt(ctx, cipher, plain);
  if (err) {
    result.set_error(gpgme_strerror(err));
    return result;
  }
  if (verify && !signed_by(ctx, required_signer)) {
    result.set_error(GpgDecryptor::kNotSignedError,
                     DecryptResult::Failure::not_signed);
    return result;
  }

  gpgme_data_seek(plain, 0, SEEK_SET);
  char buf[4096];
  const auto wipe_buf = wipe_on_exit(buf, sizeof(buf));
  ssize_t n = 0;
  SecureString plaintext;
  secure_reserve(plaintext, 4096);
  while ((n = gpgme_data_read(plain, buf, sizeof(buf))) > 0) {
    plaintext.append(buf, static_cast<std::size_t>(n));
  }
  result.set_plaintext(std::move(plaintext));
  return result;
}

} // namespace

DecryptResult GpgDecryptor::decrypt_file(const std::filesystem::path &gpg_path,
                                         const SecureString &passphrase) const {
  return decrypt(passphrase, [&] {
    return acquire<GpgmeData>([&](gpgme_data_t *data) {
      return gpgme_data_new_from_file(data, gpg_path.c_str(), 1);
    });
  });
}

DecryptResult GpgDecryptor::decrypt_fd(int fd, const SecureString &passphrase,
                                       std::string_view required_signer) const {
  if (::lseek(fd, 0, SEEK_SET) == -1) {
    DecryptResult result;
    result.set_error("cannot rewind encrypted credentials");
    return result;
  }
  return decrypt(
      passphrase,
      [&] {
        return acquire<GpgmeData>([&](gpgme_data_t *data) {
          return gpgme_data_new_from_fd(data, fd);
        });
      },
      required_signer);
}

} // namespace methuselah
