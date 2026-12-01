#pragma once

#include "methuselah/security.hpp"

namespace methuselah {

// One entry point per macro: verify the caller, then run the flow. Each
// returns the process exit status. `argv` is the process's own argument
// vector, so the flag that selected the macro is argv[1] (the Docker macro
// can also be selected by program name).
[[nodiscard]] int run_gpg_macro(int argc, char **argv, const Security &);
[[nodiscard]] int run_git_macro(int argc, char **argv, const Security &);
[[nodiscard]] int run_dummy_macro(int argc, char **argv, const Security &);
[[nodiscard]] int run_ssh_macro(int argc, char **argv, const Security &);
[[nodiscard]] int run_aws_macro(int argc, char **argv, const Security &);
[[nodiscard]] int run_docker_macro(int argc, char **argv, const Security &);

} // namespace methuselah
