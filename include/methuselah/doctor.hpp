#pragma once

#include <sys/types.h>

#include <filesystem>
#include <iosfwd>
#include <string>
#include <string_view>
#include <vector>

namespace methuselah {

// How a doctor finding should be shown. `ok` and `info` are informational;
// only `error` makes `methuselah doctor` exit non-zero.
enum class DoctorLevel { ok, info, warning, error };

// Whether the doctor may emit ANSI colors. `automatic` colors only an
// interactive stdout, and never when NO_COLOR is set or TERM is "dumb".
enum class DoctorColorMode { automatic, always, never };

// One diagnosis with a one-line summary and an optional explanation, in the
// style of Doom's doctor: the explanation says what to do about a warning or
// an error. Neither field may contain secret material.
struct DoctorFinding {
  DoctorLevel level = DoctorLevel::info;
  std::string message;
  std::string explanation;
};

// The account-specific paths the checks use. Kept explicit so the parsing
// helpers can be tested without touching the real home directory.
struct DoctorOptions {
  std::filesystem::path home;
  std::filesystem::path config_path;
  uid_t uid = 0;
};

// What the configuration check learned. `uses_*` tells the other checks which
// optional tools and policies are relevant.
struct ConfigurationReport {
  std::vector<DoctorFinding> findings;
  bool present = false;
  bool parsed = false;
  bool uses_git = false;
  bool uses_aws = false;
  bool uses_docker = false;
};

// Inspects the configuration and every GPG file it names without decrypting
// anything. The files are checked with the same rules the credential flows
// apply: regular, owned by the user, readable, and not writable by group or
// others.
[[nodiscard]] ConfigurationReport
diagnose_configuration(const DoctorOptions &options);

// Checks one encrypted credential file the way the runtime opens it. The AWS
// and Docker flows reject a symlink as the final component, while Git
// canonicalizes the path first; pass `reject_symlink` accordingly. Exposed for
// unit tests.
[[nodiscard]] std::vector<DoctorFinding>
diagnose_credential_file(const std::filesystem::path &path,
                         std::string_view section, uid_t uid,
                         bool reject_symlink = true);

// Runs the environment, configuration, prerequisite, and caller-verification
// checks and prints a report. Returns EXIT_SUCCESS unless an error was found.
[[nodiscard]] int
run_doctor(std::ostream &out,
           DoctorColorMode color = DoctorColorMode::automatic);

} // namespace methuselah
