#pragma once

#include <boost/scope/unique_fd.hpp>
#include <boost/system/result.hpp>

#include <cerrno>
#include <cstddef>
#include <string>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace methuselah {

// Owns a file descriptor and closes it on scope exit. An unallocated one holds
// -1; test it with allocated() or explicit bool, and give it up with release()
// (which, unlike the old hand-rolled class, returns nothing: read get() first).
using UniqueFd = boost::scope::unique_fd;

enum class ReadError { io_error, too_large };

// boost::system::result calls this (found through ADL) when a failed result is
// dereferenced. Callers check first, so it is a safety net.
[[noreturn]] inline void
throw_exception_from_error(ReadError error, const boost::source_location &) {
  throw std::system_error(std::make_error_code(error == ReadError::too_large
                                                   ? std::errc::file_too_large
                                                   : std::errc::io_error));
}

// The one read-until-EOF loop. Hands each chunk to `sink(const char *, size_t)`
// as it arrives; `sink` returns false to stop because the data is too large.
// Retries EINTR.
template <typename Sink>
[[nodiscard]] boost::system::result<void, ReadError> read_chunks(int fd,
                                                                 Sink &&sink) {
  char buffer[4096];
  for (;;) {
    const ssize_t n = ::read(fd, buffer, sizeof buffer);
    if (n > 0) {
      if (!sink(static_cast<const char *>(buffer),
                static_cast<std::size_t>(n))) {
        return {boost::system::in_place_error, ReadError::too_large};
      }
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0) {
      return {boost::system::in_place_error, ReadError::io_error};
    }
    return {};
  }
}

// The bytes read, or why reading failed.
using ReadResult = boost::system::result<std::string, ReadError>;

// Reads `fd` to EOF. A file of exactly `max_bytes` is accepted; one byte more
// is too_large.
[[nodiscard]] inline ReadResult read_all(int fd, std::size_t max_bytes) {
  std::string data;
  const auto status = read_chunks(fd, [&](const char *chunk, std::size_t n) {
    if (n > max_bytes - data.size()) {
      return false;
    }
    data.append(chunk, n);
    return true;
  });
  if (!status) {
    return {boost::system::in_place_error, status.error()};
  }
  return ReadResult(std::move(data));
}

} // namespace methuselah
