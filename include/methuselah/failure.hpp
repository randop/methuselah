#pragma once

#include <boost/system/result.hpp>

#include <string>
#include <string_view>
#include <system_error>

namespace methuselah {

// Why an operation failed: a code and a fixed explanation. `reason` is never
// owned, so it must outlive the Failure: a string literal or constexpr table
// entry, which is what every producer passes. It never contains secrets.
struct Failure {
  std::errc code = std::errc::io_error;
  std::string_view reason{};
};

// boost::system::result calls this (found through ADL) from value(), operator*
// and operator-> when they are used on a failed result. Callers check first,
// so it is a safety net: it throws instead of reading a value that is not
// there.
[[noreturn]] inline void
throw_exception_from_error(const Failure &failure,
                           const boost::source_location &) {
  throw std::system_error(std::make_error_code(failure.code),
                          std::string(failure.reason));
}

// A value or a Failure. Test it before using it: `if (!r) { r.error() ... }`.
template <typename T> using Result = boost::system::result<T, Failure>;

} // namespace methuselah
