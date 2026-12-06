#include "config.h"

#include "methuselah/cli_verifier.hpp"

#include "methuselah/fd_io.hpp"
#include "methuselah/process_info.hpp"
#include "methuselah/text_util.hpp"

#include <boost/container/flat_set.hpp>

#include <spdlog/spdlog.h>

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace methuselah {
namespace {

constexpr const char *kServiceAccount = "methuselah";

constexpr std::size_t kMaxPinBytes = 1U << 16;
constexpr std::size_t kMaxFdInfoBytes = 4096;
constexpr std::size_t kMaxEnvironBytes = 4U << 20;
constexpr std::size_t kMaxMapsBytes = 16U << 20;

constexpr std::size_t kSha256HexLength = 64;

std::string proc_link(pid_t pid, const char *leaf) {
  return "/proc/" + std::to_string(pid) + "/" + leaf;
}

bool is_hex_digest(std::string_view text) {
  return text.size() == kSha256HexLength && strutil::is_hex(text);
}

bool same_file(const struct stat &a, const struct stat &b) {
  return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

std::optional<uid_t> account_uid(const char *name) {
  long size = ::sysconf(_SC_GETPW_R_SIZE_MAX);
  std::vector<char> buffer(static_cast<std::size_t>(size > 0 ? size : 16384));
  struct passwd entry{};
  struct passwd *result = nullptr;
  if (::getpwnam_r(name, &entry, buffer.data(), buffer.size(), &result) != 0 ||
      result == nullptr) {
    return std::nullopt;
  }
  return entry.pw_uid;
}

bool same_proc_object(pid_t pid, const char *leaf) {
  struct stat caller{}, self{};
  return ::stat(proc_link(pid, leaf).c_str(), &caller) == 0 &&
         ::stat((std::string("/proc/self/") + leaf).c_str(), &self) == 0 &&
         same_file(caller, self);
}

struct MapEntry {
  std::string_view perms;
  std::string_view path;
};

// "start-end perms offset dev inode   path": the path may contain spaces and
// is empty for anonymous memory. Lines that do not have the five leading
// fields are not map entries. The inode field may end the line (an anonymous
// mapping without trailing padding): such a line is still a mapping, so it
// must be inspected rather than skipped.
std::optional<MapEntry> parse_map_line(std::string_view line) {
  std::size_t pos = 0;
  std::string_view fields[5];
  for (std::size_t i = 0; i < std::size(fields); ++i) {
    while (pos < line.size() && line[pos] == ' ') {
      ++pos;
    }
    auto end = line.find(' ', pos);
    if (pos >= line.size()) {
      return std::nullopt;
    }
    if (end == std::string_view::npos) {
      if (i != std::size(fields) - 1) {
        return std::nullopt;
      }
      end = line.size();
    }
    fields[i] = line.substr(pos, end - pos);
    pos = end;
  }
  while (pos < line.size() && line[pos] == ' ') {
    ++pos;
  }
  return MapEntry{fields[1], line.substr(pos)};
}

// libffi legitimately backs closure trampolines with a memfd.
bool allowed_special_mapping(std::string_view path) {
  constexpr std::string_view kDeleted = " (deleted)";
  if (path.size() > kDeleted.size() &&
      path.substr(path.size() - kDeleted.size()) == kDeleted) {
    path.remove_suffix(kDeleted.size());
    return path == "/memfd:libffi";
  }
  return false;
}

// Value of the "Key: value" line `key` (including its colon) in a
// /proc/<pid>/status or fdinfo style text.
std::optional<std::string_view> proc_field(std::string_view text,
                                           std::string_view key) {
  while (!text.empty()) {
    const auto line = strutil::next_line(text);
    if (line.starts_with(key)) {
      return strutil::trim(line.substr(key.size()));
    }
  }
  return std::nullopt;
}

template <typename Int>
std::optional<Int> parse_int(std::string_view text, int base = 10) {
  Int value{};
  const auto [end, ec] =
      std::from_chars(text.data(), text.data() + text.size(), value, base);
  if (ec != std::errc{} || end != text.data() + text.size()) {
    return std::nullopt;
  }
  return value;
}

// Whether a /proc/<pid>/fdinfo/<fd> text describes a descriptor that can read
// (opened O_RDONLY or O_RDWR, and not a mere O_PATH reference).
bool opened_for_reading(std::string_view fdinfo) {
  const auto flags = proc_field(fdinfo, "flags:");
  const auto mode = flags ? parse_int<long>(*flags, 8) : std::nullopt;
  return mode && (*mode & O_PATH) == 0 &&
         ((*mode & O_ACCMODE) == O_RDONLY || (*mode & O_ACCMODE) == O_RDWR);
}

// Whether `pid` holds a descriptor that can read the pipe `out`.
bool holds_pipe_read_end(pid_t pid, const struct stat &out,
                         std::error_code &ec) {
  std::filesystem::directory_iterator it(proc_link(pid, "fd"), ec);
  for (const std::filesystem::directory_iterator end; !ec && it != end;
       it.increment(ec)) {
    struct stat peer{};
    if (::stat(it->path().c_str(), &peer) != 0 || !S_ISFIFO(peer.st_mode) ||
        !same_file(peer, out)) {
      continue;
    }
    const auto info = ProcessInfo::readProc(
        pid, ("fdinfo/" + it->path().filename().string()).c_str(),
        kMaxFdInfoBytes);
    if (info && opened_for_reading(*info)) {
      return true;
    }
  }
  return false;
}

// A /proc entry name that is a process id; nullopt for everything else.
std::optional<pid_t> pid_from_proc_entry(const std::string &name) {
  const auto pid = parse_int<pid_t>(name);
  return pid && *pid > 0 ? pid : std::nullopt;
}

SecurityVerdict verify_not_traced(pid_t pid) {
  // Snapshot only: this check cannot prevent a later ptrace attachment.
  const auto status = ProcessInfo::readProc(pid, "status");
  if (!status) {
    return SecurityVerdict(std::errc::io_error, "cannot read caller status");
  }
  const auto field = proc_field(*status, "TracerPid:");
  const auto tracer = field ? parse_int<long>(*field) : std::nullopt;
  if (!tracer) {
    return SecurityVerdict(std::errc::io_error,
                           "caller status lacks TracerPid");
  }
  if (*tracer != 0) {
    return SecurityVerdict(std::errc::permission_denied,
                           "caller is being traced");
  }
  return SecurityVerdict(std::errc{}, "ok");
}

} // namespace

// ---- Policy defaults -------------------------------------------------------

void CliVerifier::installation_matched(const std::filesystem::path &,
                                       const std::filesystem::path &,
                                       CallerImage &) const {}

// ---- Shared helpers --------------------------------------------------------

void CliVerifier::apply_common_defaults(Options &options,
                                        std::filesystem::path pin_file) {
  options.pin_file = std::move(pin_file);
  options.ptrace_waiver_file = "/etc/methuselah/allow-weak-ptrace";
  options.anonymous_exec_waiver_file = "/etc/methuselah/allow-anonymous-exec";
  if (const auto service = account_uid(kServiceAccount);
      service && *service != 0 && *service != ::geteuid()) {
    options.install_owners.push_back(*service);
  }
}

std::string_view
CliVerifier::next_environment_entry(std::string_view &environment) {
  const auto nul = environment.find('\0');
  const auto entry = environment.substr(0, nul);
  environment = nul == std::string_view::npos ? std::string_view{}
                                              : environment.substr(nul + 1);
  return entry;
}

bool CliVerifier::name_matches(std::string_view name,
                               std::string_view pattern) {
  if (!pattern.empty() && pattern.back() == '*') {
    return name.starts_with(pattern.substr(0, pattern.size() - 1));
  }
  return name == pattern;
}

std::optional<std::string_view>
CliVerifier::home_from_environment(std::string_view environment) {
  constexpr std::string_view kPrefix = "HOME=";
  std::optional<std::string_view> home;
  while (!environment.empty()) {
    const auto entry = next_environment_entry(environment);
    if (entry != "HOME" && !entry.starts_with(kPrefix)) {
      continue;
    }
    if (home || entry == "HOME") {
      return std::nullopt;
    }
    home = entry.substr(kPrefix.size());
  }
  if (!home || home->empty()) {
    return std::nullopt;
  }
  return home;
}

std::vector<std::string>
CliVerifier::executable_mapping_paths(std::string_view maps) {
  // A process maps a few dozen distinct files, so a sorted vector beats a
  // node-based set.
  boost::container::flat_set<std::string> unique;
  while (!maps.empty()) {
    const auto entry = parse_map_line(strutil::next_line(maps));
    if (!entry) {
      continue;
    }
    if (entry->perms.size() < 3 || entry->perms[2] != 'x' ||
        entry->path.empty() || entry->path.front() != '/') {
      continue; // not executable, anonymous, or [vdso]/[stack]-style
    }
    unique.emplace(entry->path);
  }
  return {unique.begin(), unique.end()};
}

CliVerifier::UnsafeMapping CliVerifier::unsafe_mapping(std::string_view maps) {
  auto anonymous_mapping = UnsafeMapping::none;
  while (!maps.empty()) {
    const auto entry = parse_map_line(strutil::next_line(maps));
    if (!entry || entry->perms.size() < 3 || entry->perms[2] != 'x' ||
        entry->path == "[vdso]" || entry->path == "[vsyscall]") {
      continue;
    }
    const bool anonymous = entry->path.empty() || entry->path.front() != '/';
    if (!anonymous && entry->perms[1] == 'w') {
      return UnsafeMapping::file_writable_executable;
    }
    if (anonymous && anonymous_mapping == UnsafeMapping::none) {
      anonymous_mapping = entry->perms[1] == 'w'
                              ? UnsafeMapping::anonymous_writable_executable
                              : UnsafeMapping::anonymous_executable;
    }
  }
  return anonymous_mapping;
}

std::optional<int> CliVerifier::parse_ptrace_scope(std::string_view text) {
  while (!text.empty() && (text.back() == '\n' || text.back() == ' ')) {
    text.remove_suffix(1);
  }
  int value = 0;
  const auto [end, ec] =
      std::from_chars(text.data(), text.data() + text.size(), value);
  if (text.empty() || ec != std::errc{} || end != text.data() + text.size() ||
      value < 0 || value > 3) {
    return std::nullopt;
  }
  return value;
}

std::optional<std::vector<std::string>>
CliVerifier::parse_pin_file(std::string_view text) {
  std::vector<std::string> digests;
  while (!text.empty()) {
    const std::string_view line = strutil::trim(strutil::next_line(text));
    if (line.empty() || line.front() == '#') {
      continue;
    }

    const auto space = line.find_first_of(" \t");
    const std::string_view digest = line.substr(0, space);
    if (!is_hex_digest(digest)) {
      return std::nullopt;
    }
    digests.push_back(strutil::ascii_lower(digest));
  }
  if (digests.empty()) {
    return std::nullopt;
  }
  return digests;
}

std::optional<std::string> CliVerifier::sha256_hex(int fd) {
  if (::sodium_init() < 0) {
    return std::nullopt;
  }
  crypto_hash_sha256_state state;
  crypto_hash_sha256_init(&state);

  const auto status =
      read_chunks(fd, [&state](const char *chunk, std::size_t n) {
        crypto_hash_sha256_update(
            &state, reinterpret_cast<const unsigned char *>(chunk),
            static_cast<unsigned long long>(n));
        return true;
      });
  if (!status) {
    return std::nullopt;
  }

  std::array<unsigned char, crypto_hash_sha256_BYTES> digest;
  crypto_hash_sha256_final(&state, digest.data());
  char hex[crypto_hash_sha256_BYTES * 2 + 1];
  ::sodium_bin2hex(hex, sizeof(hex), digest.data(), digest.size());
  return std::string(hex);
}

SecurityVerdict CliVerifier::verify_output_channel(const CliProfile &profile,
                                                   pid_t caller, int fd) {
  struct stat out{};
  if (::fstat(fd, &out) != 0 || !S_ISFIFO(out.st_mode)) {
    return profile.stdout_not_pipe;
  }

  std::error_code ec;
  if (!holds_pipe_read_end(caller, out, ec)) {
    if (ec) {
      return SecurityVerdict(std::errc::io_error,
                             "cannot inspect caller file descriptors");
    }
    return profile.stdout_not_read_by_cli;
  }

  // /proc can hide processes or descriptors from this user. A scan can
  // reject visible readers, but cannot prove current or future exclusivity.
  std::filesystem::directory_iterator proc("/proc", ec);
  for (const std::filesystem::directory_iterator end; !ec && proc != end;
       proc.increment(ec)) {
    const auto pid = pid_from_proc_entry(proc->path().filename().string());
    if (!pid || *pid == caller) {
      continue;
    }
    std::error_code peer_ec;
    if (holds_pipe_read_end(*pid, out, peer_ec)) {
      return SecurityVerdict(std::errc::permission_denied,
                             "another process holds a read end of stdout");
    }
  }
  if (ec) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot scan /proc for pipe readers");
  }
  return SecurityVerdict(std::errc{}, "ok");
}

// ---- The verification sequence --------------------------------------------

SecurityVerdict CliVerifier::verify_ptrace_policy() const {
  const CliProfile &p = profile();
  if (options_.min_ptrace_scope <= 0) {
    return SecurityVerdict(std::errc{}, "ok");
  }
  if (!options_.ptrace_waiver_file.empty() &&
      Security::trusted_file(options_.ptrace_waiver_file)) {
    SPDLOG_TRACE("{} ptrace_scope requirement waived by root-owned file",
                 p.trace_name);
    return SecurityVerdict(std::errc{}, "ok");
  }
  std::ifstream file(options_.ptrace_scope_file);
  std::string text;
  if (!file || !std::getline(file, text)) {
    return p.ptrace_unavailable;
  }
  const auto scope = parse_ptrace_scope(text);
  if (!scope) {
    return p.ptrace_unreadable;
  }
  if (*scope < options_.min_ptrace_scope) {
    return p.ptrace_too_low;
  }
  return SecurityVerdict(std::errc{}, "ok");
}

SecurityVerdict CliVerifier::inspect_caller_executable(pid_t pid,
                                                       CallerImage &caller) {
  caller.exe_link = proc_link(pid, "exe");
  if (::stat(caller.exe_link.c_str(), &caller.running) != 0) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot inspect caller executable");
  }
  std::error_code ec;
  caller.link_target = std::filesystem::read_symlink(caller.exe_link, ec);
  if (ec) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot read caller executable link");
  }
  if (caller.link_target.string().ends_with(" (deleted)")) {
    return SecurityVerdict(std::errc::permission_denied,
                           "caller executable was replaced on disk");
  }
  return SecurityVerdict(std::errc{}, "ok");
}

std::optional<std::filesystem::path>
CliVerifier::trusted_installation(const std::filesystem::path &candidate,
                                  const TrustPolicy &trust,
                                  std::string_view required_name) {
  auto trusted = Security::trusted_executable(candidate, trust);
  if (!trusted || trusted->filename() != required_name) {
    return std::nullopt;
  }
  return trusted;
}

// The running image must be one of the trusted CLI installations.
SecurityVerdict
CliVerifier::match_installation(const TrustPolicy &install_trust,
                                CallerImage &caller) const {
  const CliProfile &p = profile();
  bool any_trusted = false;
  for (const auto &candidate : options_.candidates) {
    SPDLOG_TRACE("checking {} installation candidate: {}", p.trace_name,
                 std::filesystem::path(candidate).string());
    const auto trusted =
        trusted_installation(candidate, install_trust, options_.required_name);
    if (!trusted) {
      continue;
    }
    any_trusted = true;
    struct stat expected{};
    if (::stat(trusted->c_str(), &expected) != 0 ||
        !same_file(caller.running, expected)) {
      continue;
    }
    installation_matched(candidate, *trusted, caller);
    return SecurityVerdict(std::errc{}, "ok");
  }
  if (!any_trusted) {
    return p.no_installation;
  }
  return p.not_trusted_cli;
}

// Optional digest pin of the running image. No pin file means no pinning.
SecurityVerdict CliVerifier::verify_pin(const std::string &exe_link) const {
  const CliProfile &p = profile();
  const TrustedFileContent file =
      Security::read_trusted_file(options_.pin_file, kMaxPinBytes);
  if (file.status == TrustedFileContent::Status::absent) {
    return SecurityVerdict(std::errc{}, "ok");
  }
  if (const auto *failure = p.pin_file.failure(file.status)) {
    return *failure;
  }

  const auto pins = parse_pin_file(file.data);
  if (!pins) {
    return p.pin_invalid;
  }
  const UniqueFd exe(::open(exe_link.c_str(), O_RDONLY | O_CLOEXEC));
  if (!exe.allocated()) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot open caller executable");
  }
  const auto digest = sha256_hex(exe.get());
  if (!digest) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot hash caller executable");
  }
  if (std::find(pins->begin(), pins->end(), *digest) == pins->end()) {
    return p.pin_mismatch;
  }
  return SecurityVerdict(std::errc{}, "ok");
}

SecurityVerdict CliVerifier::verify_arguments(pid_t pid) const {
  const CliProfile &p = profile();
  const auto args = ProcessInfo::argv(pid);
  if (!args) {
    return SecurityVerdict(std::errc::io_error, "cannot read caller arguments");
  }
  if (const auto bad = forbidden_argument(*args)) {
    SPDLOG_TRACE("{} caller argument not allowed: {}", p.trace_name, *bad);
    return p.argument_not_allowed;
  }
  return SecurityVerdict(std::errc{}, "ok");
}

// Environment and configuration the CLI started with.
SecurityVerdict
CliVerifier::verify_launch_context(pid_t pid, const CallerImage &caller) const {
  const CliProfile &p = profile();
  const auto environment =
      ProcessInfo::readProc(pid, "environ", kMaxEnvironBytes);
  if (!environment) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot read caller environment");
  }
  if (!same_proc_object(pid, "root") || !same_proc_object(pid, "ns/mnt")) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot verify caller filesystem context");
  }
  if (const auto bad = forbidden_environment_entry(*environment, caller)) {
    SPDLOG_TRACE("{} caller environment variable not allowed: {}", p.trace_name,
                 *bad);
    return p.environment_not_allowed;
  }
  return verify_home(*environment);
}

// Executable memory must come from trusted files, apart from what an explicit
// root-owned waiver allows.
SecurityVerdict
CliVerifier::verify_memory_maps(pid_t pid,
                                const TrustPolicy &install_trust) const {
  const CliProfile &p = profile();
  const auto maps = ProcessInfo::readProc(pid, "maps", kMaxMapsBytes);
  if (!maps) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot read caller memory map");
  }
  const auto mapping = unsafe_mapping(*maps);
  if (mapping == UnsafeMapping::file_writable_executable) {
    return p.writable_executable_file;
  }
  if (mapping != UnsafeMapping::none) {
    if (!options_.anonymous_exec_waiver_file.empty() &&
        Security::trusted_file(options_.anonymous_exec_waiver_file)) {
      SPDLOG_TRACE("{} anonymous executable memory waived by root-owned file",
                   p.trace_name);
    } else if (mapping == UnsafeMapping::anonymous_writable_executable) {
      return p.writable_executable_memory;
    } else {
      return p.anonymous_executable_memory;
    }
  }
  for (const auto &path : executable_mapping_paths(*maps)) {
    if (allowed_special_mapping(path)) {
      continue;
    }
    if (!Security::trusted_file(path, install_trust)) {
      SPDLOG_TRACE("{} caller has untrusted code mapped: {}", p.trace_name,
                   path);
      return p.untrusted_code;
    }
  }
  return SecurityVerdict(std::errc{}, "ok");
}

SecurityVerdict CliVerifier::verify(pid_t pid) const {
  if (pid <= 1) {
    return profile().no_parent;
  }
  const TrustPolicy install_trust{options_.install_owners};
  CallerImage caller;

  // The order matters: cheap identity checks first, then everything read from
  // the caller's /proc entries, then the final "still the same process" check.
  if (const auto v = verify_ptrace_policy(); !v.passed()) {
    return v;
  }
  const UniqueFd caller_pidfd(
      static_cast<int>(::syscall(SYS_pidfd_open, pid, 0U)));
  if (!caller_pidfd.allocated()) {
    return SecurityVerdict(std::errc::io_error,
                           "cannot obtain caller process handle");
  }
  if (const auto v = verify_not_traced(pid); !v.passed()) {
    return v;
  }
  if (const auto v = inspect_caller_executable(pid, caller); !v.passed()) {
    return v;
  }
  if (const auto v = match_installation(install_trust, caller); !v.passed()) {
    return v;
  }
  if (const auto v = verify_pin(caller.exe_link); !v.passed()) {
    return v;
  }
  if (const auto v = verify_arguments(pid); !v.passed()) {
    return v;
  }
  if (const auto v = verify_launch_context(pid, caller); !v.passed()) {
    return v;
  }
  if (const auto v = verify_memory_maps(pid, install_trust); !v.passed()) {
    return v;
  }

  // A pidfd becomes readable on exit even if the PID has since been reused.
  // Check it after the last numeric PID lookup, and still check for exec.
  struct stat after{};
  struct pollfd caller_event{
      .fd = caller_pidfd.get(), .events = POLLIN, .revents = 0};
  if (::stat(caller.exe_link.c_str(), &after) != 0 ||
      !same_file(caller.running, after) || ::poll(&caller_event, 1, 0) != 0) {
    return SecurityVerdict(std::errc::io_error,
                           "caller changed during verification");
  }
  return SecurityVerdict(std::errc{}, "ok");
}

} // namespace methuselah
