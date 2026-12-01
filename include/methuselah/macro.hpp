#pragma once

namespace methuselah {

// The macros Methuselah can run, selected by --macro=<name> (the Docker macro
// also by the helper's program name). See Application.
enum class Macro { Gpg, Git, Dummy, Ssh, Aws, Docker };

} // namespace methuselah
