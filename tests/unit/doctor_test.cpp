// Unit tests for the doctor diagnostics: configuration parsing, the rules
// applied to encrypted credential files, and the usage classification the
// environment checks rely on.
//
// Run with: meson test -C .build

#include "methuselah/doctor.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

using namespace methuselah;

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                            \
  do {                                                                         \
    ++g_checks;                                                                \
    if (!(cond)) {                                                             \
      ++g_failures;                                                            \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
    }                                                                          \
  } while (0)

namespace fs = std::filesystem;

class TestDirectory {
public:
  explicit TestDirectory(const fs::path &parent = fs::temp_directory_path()) {
    std::string pattern = (parent / "methuselah-doctor.XXXXXX").string();
    if (::mkdtemp(pattern.data()) != nullptr) {
      path = pattern;
    }
    CHECK(!path.empty());
  }

  TestDirectory(const TestDirectory &) = delete;
  TestDirectory &operator=(const TestDirectory &) = delete;

  ~TestDirectory() {
    if (!path.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
      CHECK(!ec);
    }
  }

  std::filesystem::path path;
};

void write_file(const fs::path &path, std::string_view text,
                fs::perms permissions = fs::perms::owner_read |
                                        fs::perms::owner_write) {
  CHECK(std::ofstream(path, std::ios::trunc) << text);
  std::error_code ec;
  fs::permissions(path, permissions, fs::perm_options::replace, ec);
  CHECK(!ec);
}

bool has_level(const std::vector<DoctorFinding> &findings, DoctorLevel level) {
  return std::any_of(
      findings.begin(), findings.end(),
      [level](const auto &finding) { return finding.level == level; });
}

bool has_message(const std::vector<DoctorFinding> &findings, DoctorLevel level,
                 std::string_view text) {
  return std::any_of(findings.begin(), findings.end(),
                     [level, text](const auto &finding) {
                       return finding.level == level &&
                              finding.message.find(text) != std::string::npos;
                     });
}

DoctorOptions options_for(const TestDirectory &dir) {
  return DoctorOptions{dir.path, dir.path / "methuselah.conf", ::getuid()};
}

void test_credential_file() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const fs::path file = dir.path / "credentials.gpg";
  write_file(file, "ciphertext\n");
  auto findings = diagnose_credential_file(file, "aws:default", ::getuid());
  CHECK(findings.size() == 1 && findings[0].level == DoctorLevel::ok);
  CHECK(!has_level(findings, DoctorLevel::warning));
  CHECK(!has_level(findings, DoctorLevel::error));

  const fs::path missing = dir.path / "missing.gpg";
  findings = diagnose_credential_file(missing, "aws:default", ::getuid());
  CHECK(has_level(findings, DoctorLevel::error));

  const fs::path link = dir.path / "link.gpg";
  std::error_code ec;
  fs::create_symlink(file, link, ec);
  CHECK(!ec);
  findings = diagnose_credential_file(link, "aws:default", ::getuid());
  CHECK(has_level(findings, DoctorLevel::error));
  CHECK(has_message(findings, DoctorLevel::error, "symlink"));

  // Git resolves the path before opening it, so the same link is acceptable.
  findings = diagnose_credential_file(link, "git.example", ::getuid(), false);
  CHECK(findings.size() == 1 && findings[0].level == DoctorLevel::ok);

  const fs::path dangling = dir.path / "dangling.gpg";
  fs::create_symlink(missing, dangling, ec);
  CHECK(!ec);
  findings =
      diagnose_credential_file(dangling, "git.example", ::getuid(), false);
  CHECK(has_level(findings, DoctorLevel::error));
  CHECK(has_message(findings, DoctorLevel::error, "target"));

  const fs::path directory = dir.path / "directory.gpg";
  CHECK(fs::create_directory(directory));
  findings = diagnose_credential_file(directory, "aws:default", ::getuid());
  CHECK(has_level(findings, DoctorLevel::error));

  write_file(file, ""); // empty
  findings = diagnose_credential_file(file, "aws:default", ::getuid());
  CHECK(has_level(findings, DoctorLevel::warning));
  CHECK(!has_level(findings, DoctorLevel::error));

  write_file(file, "ciphertext\n",
             fs::perms::owner_read | fs::perms::owner_write |
                 fs::perms::group_write | fs::perms::group_read);
  findings = diagnose_credential_file(file, "aws:default", ::getuid());
  CHECK(has_level(findings, DoctorLevel::error));
  CHECK(has_message(findings, DoctorLevel::error, "writable"));

  write_file(file, "ciphertext\n");
  findings = diagnose_credential_file(file, "aws:default", ::getuid());
  CHECK(findings.size() == 1 && findings[0].level == DoctorLevel::ok);

  // Root bypasses the read permission bits, so only a normal account can test
  // this branch.
  if (::geteuid() != 0) {
    write_file(file, "ciphertext\n", fs::perms::none);
    findings = diagnose_credential_file(file, "aws:default", ::getuid());
    CHECK(has_message(findings, DoctorLevel::error, "not readable"));
  }
}

void test_wrapper_script() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const fs::path missing = dir.path / "missing-wrapper";
  auto findings = diagnose_wrapper(missing, ::getuid());
  CHECK(has_level(findings, DoctorLevel::error));
  CHECK(has_message(findings, DoctorLevel::error, "does not exist"));

  const fs::path wrapper = dir.path / "methuselah-gpg-wrapper";
  write_file(wrapper, "#!/bin/sh\nexec methuselah --macro=gpg\n",
             fs::perms::owner_all);
  findings = diagnose_wrapper(wrapper, ::getuid());
  CHECK(findings.size() == 1 && findings[0].level == DoctorLevel::ok);

  // A symlink to a private executable is a normal way to install a wrapper.
  const fs::path link = dir.path / "linked-wrapper";
  std::error_code ec;
  fs::create_symlink(wrapper, link, ec);
  CHECK(!ec);
  findings = diagnose_wrapper(link, ::getuid());
  CHECK(findings.size() == 1 && findings[0].level == DoctorLevel::ok);

  const fs::path directory = dir.path / "wrapper-directory";
  CHECK(fs::create_directory(directory));
  findings = diagnose_wrapper(directory, ::getuid());
  CHECK(has_level(findings, DoctorLevel::error));
  CHECK(has_message(findings, DoctorLevel::error, "not a regular file"));

  write_file(wrapper, "#!/bin/sh\n",
             fs::perms::owner_read | fs::perms::owner_write);
  findings = diagnose_wrapper(wrapper, ::getuid());
  CHECK(has_message(findings, DoctorLevel::error, "not executable"));

  write_file(wrapper, "#!/bin/sh\n",
             fs::perms::owner_all | fs::perms::group_write);
  findings = diagnose_wrapper(wrapper, ::getuid());
  CHECK(has_message(findings, DoctorLevel::warning, "writable"));
}

void test_missing_configuration() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const auto report = diagnose_configuration(options_for(dir));
  CHECK(!report.present);
  CHECK(!report.parsed);
  CHECK(!report.uses_git);
  CHECK(!report.uses_aws);
  CHECK(!report.uses_docker);
  CHECK(has_level(report.findings, DoctorLevel::warning));
  CHECK(!has_level(report.findings, DoctorLevel::error));
}

void test_empty_configuration() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  write_file(dir.path / "methuselah.conf", "");
  const auto report = diagnose_configuration(options_for(dir));
  CHECK(report.present);
  CHECK(!report.parsed);
  CHECK(has_message(report.findings, DoctorLevel::warning, "empty"));
  CHECK(!has_level(report.findings, DoctorLevel::error));
}

void test_valid_configuration() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const fs::path git_file = dir.path / "github.gpg";
  const fs::path aws_file = dir.path / "prod.gpg";
  const fs::path docker_file = dir.path / "ghcr.gpg";
  write_file(git_file, "git ciphertext\n");
  write_file(aws_file, "aws ciphertext\n");
  write_file(docker_file, "docker ciphertext\n");

  write_file(dir.path / "methuselah.conf", "[ui]\n"
                                           "theme = dark\n"
                                           "fps = true\n"
                                           "project_tag = false\n"
                                           "\n"
                                           "[github.com]\n"
                                           "gpgfile = " +
                                               git_file.string() +
                                               "\n"
                                               "\n"
                                               "[aws:Prod]\n"
                                               "gpgfile = " +
                                               aws_file.string() +
                                               "\n"
                                               "\n"
                                               "[docker:ghcr.io]\n"
                                               "gpgfile = " +
                                               docker_file.string() + "\n");

  const auto report = diagnose_configuration(options_for(dir));
  CHECK(report.present);
  CHECK(report.parsed);
  CHECK(report.uses_git);
  CHECK(report.uses_aws);
  CHECK(report.uses_docker);
  CHECK(has_level(report.findings, DoctorLevel::ok));
  CHECK(!has_level(report.findings, DoctorLevel::warning));
  CHECK(!has_level(report.findings, DoctorLevel::error));
}

void test_unknown_key() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const fs::path file = dir.path / "credentials.gpg";
  write_file(file, "ciphertext\n");
  write_file(dir.path / "methuselah.conf", "[ui]\n"
                                           "theme = dark\n"
                                           "tme = dark\n"
                                           "\n"
                                           "[github.com]\n"
                                           "gpgfile = " +
                                               file.string() +
                                               "\n"
                                               "gpgfle = /ignored\n");

  const auto report = diagnose_configuration(options_for(dir));
  CHECK(report.parsed);
  CHECK(has_message(report.findings, DoctorLevel::warning, "tme"));
  CHECK(has_message(report.findings, DoctorLevel::warning, "gpgfle"));
  CHECK(!has_level(report.findings, DoctorLevel::error));
}

void test_missing_gpgfile() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  write_file(dir.path / "methuselah.conf", "aws:ignored = value\n"
                                           "docker:ignored =\n"
                                           "[aws:default]\nother = value\n"
                                           "[git.empty]\n# no settings\n");

  const auto report = diagnose_configuration(options_for(dir));
  CHECK(report.parsed);
  CHECK(report.uses_aws);
  CHECK(!report.uses_docker);
  CHECK(report.uses_git);
  CHECK(has_message(report.findings, DoctorLevel::error,
                    "[aws:default] has no gpgfile"));
  CHECK(has_message(report.findings, DoctorLevel::error,
                    "[git.empty] has no gpgfile"));
  CHECK(!has_message(report.findings, DoctorLevel::error, "ignored"));
  CHECK(has_message(report.findings, DoctorLevel::warning, "unknown key"));
}

void test_bad_theme() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  constexpr std::string_view rejected = "sentinel-rejected-value";
  const auto options = options_for(dir);
  for (const auto &[key, accepted] :
       {std::pair{"theme", "auto, light or dark"},
        std::pair{"fps", "true, yes, on, 1, false, no, off or 0"}}) {
    write_file(options.config_path, "[ui]\n" + std::string(key) + " = " +
                                        std::string(rejected) + "\n");
    const auto report = diagnose_configuration(options);
    CHECK(report.present);
    CHECK(!report.parsed);
    CHECK(has_message(report.findings, DoctorLevel::error, "cannot be parsed"));
    CHECK(std::any_of(report.findings.begin(), report.findings.end(),
                      [&](const auto &finding) {
                        return finding.level == DoctorLevel::error &&
                               finding.explanation.find(key) !=
                                   std::string::npos &&
                               finding.explanation.find(accepted) !=
                                   std::string::npos;
                      }));
    CHECK(std::none_of(report.findings.begin(), report.findings.end(),
                       [&](const auto &finding) {
                         return finding.message.find(rejected) !=
                                    std::string::npos ||
                                finding.explanation.find(rejected) !=
                                    std::string::npos;
                       }));
  }
}

void test_duplicate_section() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  write_file(dir.path / "methuselah.conf", "[git.example]\n"
                                           "gpgfile = /first\n"
                                           "[git.example]\n"
                                           "gpgfile = /second\n");
  const auto report = diagnose_configuration(options_for(dir));
  CHECK(report.present);
  CHECK(!report.parsed);
  CHECK(has_level(report.findings, DoctorLevel::error));
}

void test_empty_duplicate_section() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const auto options = options_for(dir);
  const auto file = dir.path / "credentials.gpg";
  write_file(file, "ciphertext\n");
  write_file(options.config_path,
             "[git.example]\n[git.example]\ngpgfile=" + file.string() + "\n");
  const auto report = diagnose_configuration(options);
  CHECK(report.parsed);
  CHECK(has_message(report.findings, DoctorLevel::error,
                    "[git.example] has no gpgfile"));
  CHECK(has_message(report.findings, DoctorLevel::ok, "[git.example] gpgfile"));
}

void test_bad_credential_file() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const fs::path target = dir.path / "target.gpg";
  const fs::path link = dir.path / "link.gpg";
  write_file(target, "ciphertext\n");
  std::error_code ec;
  fs::create_symlink(target, link, ec);
  CHECK(!ec);
  write_file(dir.path / "methuselah.conf", "[git.example]\n"
                                           "gpgfile = " +
                                               link.string() + "\n");
  auto report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::ok, "[git.example] gpgfile"));
  CHECK(!has_level(report.findings, DoctorLevel::error));

  write_file(dir.path / "methuselah.conf", "[aws:default]\n"
                                           "gpgfile = " +
                                               link.string() + "\n");
  report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::error, "symlink"));

  const auto unresolved = dir.path / "absent" / ".." / "target.gpg";
  write_file(dir.path / "methuselah.conf",
             "[git.example]\ngpgfile = " + unresolved.string() +
                 "\n[aws:default]\ngpgfile = " + unresolved.string() + "\n");
  report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::ok, "[git.example] gpgfile"));
  CHECK(has_message(report.findings, DoctorLevel::error, "does not exist"));

  // The same path needs both rulings when Git and AWS share it.
  write_file(dir.path / "methuselah.conf", "[git.example]\n"
                                           "gpgfile = " +
                                               link.string() +
                                               "\n[aws:default]\n"
                                               "gpgfile = " +
                                               link.string() + "\n");
  report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::error, "symlink"));

  write_file(target, "ciphertext\n",
             fs::perms::owner_read | fs::perms::owner_write |
                 fs::perms::group_write);
  write_file(dir.path / "methuselah.conf", "[git.example]\n"
                                           "gpgfile = " +
                                               target.string() + "\n");
  report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::warning, "writable"));
  CHECK(!has_level(report.findings, DoctorLevel::error));
}

void test_first_host_match() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const auto options = options_for(dir);
  const auto file = dir.path / "credentials.gpg";
  write_file(file, "ciphertext\n");
  write_file(options.config_path,
             "[Git.Example]\ngpgfile = " + file.string() +
                 "\n[git.example]\ngpgfile = missing.gpg\n");
  auto report = diagnose_configuration(options);
  CHECK(has_message(report.findings, DoctorLevel::ok, "[Git.Example] gpgfile"));
  CHECK(!has_level(report.findings, DoctorLevel::error));

  write_file(options.config_path,
             "[Git.Example]\ngpgfile =\n[git.example]\ngpgfile = " +
                 file.string() + "\n");
  report = diagnose_configuration(options);
  CHECK(has_message(report.findings, DoctorLevel::error,
                    "[Git.Example] has no gpgfile"));
  CHECK(!has_message(report.findings, DoctorLevel::ok, "gpgfile"));
}

void test_obsolete_configuration() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  CHECK(fs::create_directory(dir.path / ".config"));
  write_file(dir.path / ".config" / "pinentry.methuselah",
             "[git.example]\ngpgfile=/old\n");

  const auto report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::warning, "obsolete"));
  CHECK(!report.present); // the new configuration is still missing
}

void test_unexpanded_variable() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  write_file(dir.path / "methuselah.conf",
             "[git.example]\n"
             "gpgfile = $XDG_DATA_HOME/credentials.gpg\n");
  const auto report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::warning,
                    "unexpanded variable"));
}

void test_relative_gpgfile() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  write_file(dir.path / "methuselah.conf", "[git.example]\n"
                                           "gpgfile = credentials.gpg\n");
  const auto report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::warning, "relative path"));
}

void test_report_colors() {
  std::ostringstream plain;
  (void)run_doctor(plain, DoctorColorMode::never);
  CHECK(plain.str().find("The doctor will see you now...") !=
        std::string::npos);
  CHECK(plain.str().find("methuselah-gpg-wrapper") != std::string::npos);
  CHECK(plain.str().find("methuselah-ssh-wrapper") != std::string::npos);
  CHECK(plain.str().find("\x1b[") == std::string::npos);

  // A non-standard stream is never a terminal, so automatic stays plain.
  std::ostringstream automatic;
  (void)run_doctor(automatic);
  CHECK(automatic.str().find("\x1b[") == std::string::npos);

  std::ostringstream colored;
  (void)run_doctor(colored, DoctorColorMode::always);
  CHECK(colored.str().find("\x1b[1;34m") != std::string::npos);
  CHECK(colored.str().find("\x1b[0m") != std::string::npos);
}

void test_invalid_aws_profile() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const fs::path file = dir.path / "credentials.gpg";
  write_file(file, "ciphertext\n");
  write_file(dir.path / "methuselah.conf", "[aws:bad/name]\n"
                                           "gpgfile = " +
                                               file.string() + "\n");
  const auto report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::warning,
                    "not a valid AWS profile"));
}

// resolve_path() expands $HOME wherever the next character does not continue a
// variable name, so these forms are anchored at the home directory and do not
// depend on the working directory. $HOMEDIR is another variable.
void test_home_anchored_gpgfile() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  write_file(dir.path / "methuselah.conf", "[dot.example]\n"
                                           "gpgfile = $HOME.bak/x.gpg\n"
                                           "[braces.example]\n"
                                           "gpgfile = ${HOME}x.gpg\n"
                                           "[tilde.example]\n"
                                           "gpgfile = ~/x.gpg\n"
                                           "[other.example]\n"
                                           "gpgfile = $HOMEDIR/x.gpg\n");
  const auto report = diagnose_configuration(options_for(dir));
  for (const std::string_view section :
       {"dot.example", "braces.example", "tilde.example"}) {
    CHECK(!has_message(report.findings, DoctorLevel::warning,
                       "[" + std::string(section) + "] gpgfile is a relative"));
  }
  CHECK(has_message(report.findings, DoctorLevel::warning,
                    "[other.example] gpgfile is a relative path"));
  CHECK(has_message(report.findings, DoctorLevel::warning,
                    "[other.example] gpgfile contains an unexpanded variable"));
}

void test_unsupported_tilde() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  write_file(dir.path / "methuselah.conf", "[git.example]\n"
                                           "gpgfile = ~someone/x.gpg\n");
  const auto report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::warning,
                    "unsupported ~user path"));
  CHECK(!has_message(report.findings, DoctorLevel::warning, "relative path"));
}

void test_file_ownership() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const fs::path file = dir.path / "credentials.gpg";
  write_file(file, "ciphertext\n");
  const auto findings =
      diagnose_credential_file(file, "aws:default", ::getuid() + 1);
  CHECK(findings.size() == 1);
  CHECK(has_message(findings, DoctorLevel::error, "not owned by you"));
  const auto git_findings =
      diagnose_credential_file(file, "git.example", ::getuid() + 1, false);
  CHECK(has_message(git_findings, DoctorLevel::warning, "not owned by you"));
  CHECK(!has_level(git_findings, DoctorLevel::error));

  write_file(dir.path / "methuselah.conf", "[git.example]\n"
                                           "gpgfile = " +
                                               file.string() + "\n");
  auto options = options_for(dir);
  options.uid = ::getuid() + 1;
  const auto report = diagnose_configuration(options);
  CHECK(has_message(report.findings, DoctorLevel::error,
                    "configuration file " + options.config_path.string() +
                        " is not owned by you"));
}

void test_configuration_file_rules() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const fs::path config = dir.path / "methuselah.conf";
  write_file(config, "[ui]\nfps = yes\n",
             fs::perms::owner_read | fs::perms::owner_write |
                 fs::perms::group_write);
  auto report = diagnose_configuration(options_for(dir));
  CHECK(has_message(report.findings, DoctorLevel::error,
                    "is writable by group or others"));
  CHECK(report.parsed); // the problem is reported, but the file is still read

  CHECK(fs::remove(config));
  CHECK(fs::create_directory(config));
  report = diagnose_configuration(options_for(dir));
  CHECK(report.present);
  CHECK(!report.parsed);
  CHECK(has_message(report.findings, DoctorLevel::error,
                    "is not a regular file"));

  CHECK(fs::remove(config));
  const auto target = dir.path / "target";
  write_file(target, "[ui]\nfps = yes\n");
  fs::create_symlink(target, config);
  report = diagnose_configuration(options_for(dir));
  CHECK(report.parsed);
  CHECK(!has_level(report.findings, DoctorLevel::error));

  CHECK(fs::remove(target));
  CHECK(::mkfifo(target.c_str(), 0600) == 0);
  report = diagnose_configuration(options_for(dir));
  CHECK(report.present);
  CHECK(!report.parsed);
  CHECK(has_message(report.findings, DoctorLevel::error,
                    "is not a regular file"));
}

// The summary names each count with the right verb and plural, and only an
// error changes the exit status.
void test_summary() {
  TestDirectory dir;
  if (dir.path.empty()) {
    return;
  }

  const TrustPolicy trust{{0, ::getuid()}};
  const auto waiver = dir.path / "allow-anonymous-exec";

  std::ostringstream clean;
  CHECK(run_doctor_cli_checks(clean, waiver, {}, trust) == EXIT_SUCCESS);
  CHECK(clean.str().find("Everything seems fine, happy credentialing!") !=
        std::string::npos);
  CHECK(clean.str().find("There ") == std::string::npos);

  // A waiver that is not trusted (the temporary directory is not) is a
  // warning, and a warning alone still succeeds.
  write_file(waiver, "");
  std::ostringstream one_warning;
  CHECK(run_doctor_cli_checks(one_warning, waiver, {}, trust) == EXIT_SUCCESS);
  CHECK(one_warning.str().find("\nThere is 1 warning!\n") != std::string::npos);
  CHECK(one_warning.str().find("There are") == std::string::npos);
  CHECK(one_warning.str().find("Everything seems fine") == std::string::npos);

  // No installation to find is an error; an absent pin adds a second warning.
  CliVerifier::Options options("fixture-cli");
  options.candidates = {dir.path / "line\nbreak\x1b[2J"};
  std::ostringstream mixed;
  CHECK(run_doctor_cli_checks(
            mixed, waiver,
            {{DoctorCli::aws, options, dir.path / "missing-signers"}},
            trust) == EXIT_FAILURE);
  CHECK(mixed.str().find("\nThere are 2 warnings!\n") != std::string::npos);
  CHECK(mixed.str().find("\nThere is 1 error!\n") != std::string::npos);
  CHECK(mixed.str().find("Expected one of:\n              - ") !=
        std::string::npos);
  CHECK(mixed.str().find("line\\x0abreak\\x1b[2J\n") != std::string::npos);
  CHECK(mixed.str().find("\x1b") == std::string::npos);
}

// Remove the executable as soon as Doctor announces it, before the pin check.
class RemoveOnAnnouncement : public std::stringbuf {
public:
  explicit RemoveOnAnnouncement(const fs::path &path) : path_(path) {}

protected:
  std::streamsize xsputn(const char *data, std::streamsize size) override {
    if (std::string_view(data, static_cast<std::size_t>(size))
            .find("installation is trusted:") != std::string_view::npos) {
      CHECK(fs::remove(path_));
    }
    return std::stringbuf::xsputn(data, size);
  }

private:
  fs::path path_;
};

void test_caller_policies() {
  TestDirectory dir(fs::current_path());
  if (dir.path.empty()) {
    return;
  }
  const TrustPolicy trust{{0, ::getuid()}};
  const auto waiver = dir.path / "allow-anonymous-exec";
  const auto pin = dir.path / "cli.sha256";
  const auto signer = dir.path / "cli-signers";
  const auto candidate = dir.path / "fixture-cli";
  if (!Security::trusted_directory(dir.path, trust)) {
    std::printf(
        "SKIP doctor caller policies: test path has untrusted ancestors\n");
    return;
  }

  CliVerifier::Options options("fixture-cli");
  const auto loop = dir.path / "loop";
  fs::create_directory_symlink(loop, loop);
  options.candidates = {dir.path / "missing" / "fixture-cli",
                        loop / "fixture-cli", candidate};
  options.install_owners = trust.owners;
  options.pin_file = pin;
  write_file(candidate, "abc", fs::perms::owner_all);

  // Exactly the SHA-256 of the fixture's three bytes, calculated independently.
  constexpr std::string_view digest =
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
  const auto expect = [&](DoctorCli cli, int status, std::string_view finding) {
    std::ostringstream out;
    CHECK(run_doctor_cli_checks(out, waiver, {{cli, options, signer}}, trust) ==
          status);
    CHECK(out.str().find(finding) != std::string::npos);
  };
  for (const auto cli : {DoctorCli::aws, DoctorCli::docker}) {
    const std::string name = cli == DoctorCli::aws ? "AWS" : "Docker";
    const std::string signer_name =
        cli == DoctorCli::aws ? "default" : "example.com";
    write_file(pin, std::string(digest) + "  fixture-cli\n");
    write_file(signer, signer_name + " " + std::string(40, 'a') + "\n");
    write_file(waiver, "");
    expect(cli, EXIT_SUCCESS,
           "OK      the " + name + " CLI pin file lists 1 digest");
    expect(cli, EXIT_SUCCESS, "matches a pinned digest");
    expect(cli, EXIT_SUCCESS, "installation location is inaccessible");
    expect(cli, EXIT_SUCCESS, "installation is trusted: " + candidate.string());
    expect(cli, EXIT_SUCCESS,
           "OK      the " + name + " signer policy lists 1 key");
    expect(cli, EXIT_SUCCESS,
           "WARNING anonymous executable memory waiver is active");

    write_file(waiver, "", fs::perms::owner_all | fs::perms::group_write);
    expect(
        cli, EXIT_SUCCESS,
        "WARNING anonymous executable memory waiver exists but is not trusted");
    CHECK(fs::remove(waiver));
    // A loop in an ancestor produces a status failure even as root.
    std::ostringstream out;
    CHECK(run_doctor_cli_checks(out, loop / "policy", {}, trust) ==
          EXIT_FAILURE);
    CHECK(
        out.str().find(
            "ERROR   cannot inspect the anonymous executable memory waiver") !=
        std::string::npos);
    write_file(pin, std::string(64, '0') + "  fixture-cli\n");
    expect(cli, EXIT_FAILURE,
           "ERROR   the " + name + " CLI executable " + candidate.string() +
               " does not match any pinned digest");
    write_file(pin, "wrong format\n");
    expect(cli, EXIT_FAILURE,
           "ERROR   the " + name + " CLI pin file " + pin.string() +
               " is malformed");
    write_file(pin, digest);
    write_file(signer, signer_name + " invalid\n");
    expect(cli, EXIT_FAILURE,
           "ERROR   the " + name + " signer policy " + signer.string() +
               " is malformed");
  }
  write_file(signer, "default " + std::string(40, 'a') + "\n");
  RemoveOnAnnouncement buffer(candidate);
  std::ostream out(&buffer);
  CHECK(run_doctor_cli_checks(out, waiver, {{DoctorCli::aws, options, signer}},
                              trust) == EXIT_FAILURE);
  CHECK(buffer.str().find("pin check did not complete") != std::string::npos);
}

} // namespace

int main() {
  test_credential_file();
  test_wrapper_script();
  test_missing_configuration();
  test_empty_configuration();
  test_valid_configuration();
  test_unknown_key();
  test_missing_gpgfile();
  test_bad_theme();
  test_duplicate_section();
  test_empty_duplicate_section();
  test_bad_credential_file();
  test_first_host_match();
  test_obsolete_configuration();
  test_unexpanded_variable();
  test_relative_gpgfile();
  test_report_colors();
  test_invalid_aws_profile();
  test_home_anchored_gpgfile();
  test_unsupported_tilde();
  test_file_ownership();
  test_configuration_file_rules();
  test_summary();
  test_caller_policies();

  std::printf("%d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
