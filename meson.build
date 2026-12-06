project(
    'methuselah',
    'cpp',
    version: run_command('cat', 'VERSION', check: true).stdout().strip(),
    default_options: [
        'cpp_std=c++20',
        'buildtype=release',
        'optimization=3',
        'strip=true',
        'b_lto=true',
        'b_ndebug=true',
    ],
    meson_version: '>= 1.0.1',
)

# Dependencies
cmake = import('cmake')

raylib_opts = cmake.subproject_options()
raylib_opts.add_cmake_defines(
    {
        'BUILD_EXAMPLES': false,
        'BUILD_GAMES': false,
        'PLATFORM': 'Desktop',
        'GRAPHICS': 'GRAPHICS_API_OPENGL_33',
    },
)
raylib_proj = cmake.subproject('raylib', options: raylib_opts)
raylib_dep = raylib_proj.dependency('raylib')

raygui_proj = subproject(
    'raygui',
    default_options: [
        'warning_level=0',
        'werror=false',
    ],
)
raygui_inc = raygui_proj.get_variable('raygui_inc')

x11_dep = dependency('x11')
gl_dep = dependency('gl')
xi_dep = dependency('xi')
xrandr_dep = dependency('xrandr')
xcursor_dep = dependency('xcursor')

gpgme_dep = dependency('gpgme', required: true, version: '>=2.3.1', static: true)

gpgerror_dep = dependency(
    'gpg-error',
    required: true,
    version: '>=1.61',
    static: true,
)

boost_dep = dependency(
    'boost',
    required: true,
    version: '>=1.92.0',
    static: true,
    modules: ['filesystem', 'container', 'context'],
)

# Detect whether the compiler supports C++23 std::format
cxx = meson.get_compiler('cpp')
have_std_format = cxx.compiles(
    '''
  #include <format>
  int main() {
    auto s = std::format("{}", 42);
    return s.empty() ? 1 : 0;
  }
''',
    name: 'C++23 std::format support',
    args: ['-std=c++23'],
)

if not have_std_format
    warning(
        'Compiler does not support C++23 std::format – disabling spdlog std_format',
    )
endif

fmt_dep = dependency('fmt', version: '>=12.0.0', fallback: ['fmt', 'fmt_dep'])

spdlog_dep = dependency(
    'spdlog',
    version: '>=1.17',
    default_options: [
        'compile_library=false',
        'std_format=' + (have_std_format ? 'enabled' : 'disabled'),
    ],
)

sodium_dep = dependency(
    'libsodium',
    required: true,
    version: '>=1.0.22',
    static: true,
)

assuan_dep = dependency(
    'libassuan',
    required: true,
    version: '>=3.0.2',
    static: true,
)

# Configuration
conf = configuration_data()
conf.set('PROJECT_NAME', meson.project_name())
conf.set('PROJECT_VERSION', meson.project_version())
conf.set('PROJECT_DESCRIPTION', 'pinentry helper')
if get_option('buildtype').startswith('release')
    conf.set('SPDLOG_ACTIVE_LEVEL', 'SPDLOG_LEVEL_INFO')
    conf.set('SPDLOG_DEFAULT_LEVEL', 'spdlog::level::info')
else
    conf.set('PROJECT_DESCRIPTION', 'pinentry DEBUG')
    conf.set('SPDLOG_ACTIVE_LEVEL', 'SPDLOG_LEVEL_TRACE')
    conf.set('SPDLOG_DEFAULT_LEVEL', 'spdlog::level::trace')
endif

config_h = configure_file(
    input: 'config.h.in',
    output: 'config.h',
    configuration: conf,
)

threads_dep = dependency('threads')

# Core: the credential-helper logic that needs neither raylib nor GPG. It is
# one static library so the executable and every unit test share a single
# source list instead of repeating it.
core_sources = files(
    'src/assuan_text.cpp',
    'src/aws_cli_verifier.cpp',
    'src/aws_credentials.cpp',
    'src/aws_signers.cpp',
    'src/cli_signer.cpp',
    'src/cli_verifier.cpp',
    'src/config.cpp',
    'src/desktop_theme.cpp',
    'src/doctor.cpp',
    'src/docker_cli_verifier.cpp',
    'src/docker_credentials.cpp',
    'src/docker_signers.cpp',
    'src/git_helper.cpp',
    'src/path.cpp',
    'src/process_info.cpp',
    'src/security.cpp',
    'src/ssh_helper.cpp',
)

core_lib = static_library(
    'methuselah-core',
    core_sources,
    dependencies: [boost_dep, spdlog_dep, sodium_dep, threads_dep],
    include_directories: include_directories('include'),
    cpp_args: ['-Wall', '-Wextra'],
)

core_dep = declare_dependency(
    link_with: core_lib,
    include_directories: include_directories('include'),
    dependencies: [boost_dep, spdlog_dep, sodium_dep, threads_dep],
)

sources = files(
    'src/application.cpp',
    'src/credential_flow.cpp',
    'src/git_credentials.cpp',
    'src/gpg_decrypt.cpp',
    'src/instance_lock.cpp',
    'src/logging.cpp',
    'src/macro_aws.cpp',
    'src/macro_common.cpp',
    'src/macro_docker.cpp',
    'src/macro_dummy.cpp',
    'src/macro_git.cpp',
    'src/macro_gpg.cpp',
    'src/macro_ssh.cpp',
    'src/main.cpp',
    'src/memory_guard.cpp',
    'src/pinentry_server.cpp',
    'src/signal_guard.cpp',
    'src/ui_session.cpp',
    'src/ui_theme.cpp',
)

# Executable
executable(
    'methuselah',
    sources,
    dependencies: [
        core_dep,
        raylib_dep,
        x11_dep,
        gl_dep,
        xi_dep,
        xrandr_dep,
        xcursor_dep,
        gpgme_dep,
        gpgerror_dep,
        boost_dep,
        spdlog_dep,
        assuan_dep,
        sodium_dep,
    ],
    install: true,
    include_directories: [
        include_directories('include'),
        raygui_inc,
    ],
    cpp_args: [
        '-Wall',
        '-Wextra',
    ],
)

unit_tests = executable(
    'methuselah-unit-tests',
    files('tests/unit/aws_test.cpp'),
    dependencies: [core_dep],
    cpp_args: ['-Wall', '-Wextra'],
    build_by_default: false,
    install: false,
)
test('aws credential helper', unit_tests)

theme_unit_tests = executable(
    'methuselah-theme-unit-tests',
    files('tests/unit/theme_test.cpp'),
    dependencies: [core_dep],
    cpp_args: ['-Wall', '-Wextra'],
    build_by_default: false,
    install: false,
)
test('desktop theme detection', theme_unit_tests)

doctor_unit_tests = executable(
    'methuselah-doctor-unit-tests',
    files('tests/unit/doctor_test.cpp'),
    dependencies: [core_dep],
    cpp_args: ['-Wall', '-Wextra'],
    build_by_default: false,
    install: false,
)
test('doctor diagnostics', doctor_unit_tests)

docker_unit_tests = executable(
    'methuselah-docker-unit-tests',
    files('tests/unit/docker_test.cpp'),
    dependencies: [core_dep],
    cpp_args: ['-Wall', '-Wextra'],
    build_by_default: false,
    install: false,
)
test('docker credential helper', docker_unit_tests)

# This integration test uses gpg and gpgconf to create an isolated keyring.
decrypt_fd_test = executable(
    'methuselah-decrypt-fd-test',
    files('src/gpg_decrypt.cpp', 'tests/unit/decrypt_fd_test.cpp'),
    dependencies: [boost_dep, gpgme_dep, sodium_dep],
    include_directories: include_directories('include'),
    cpp_args: ['-Wall', '-Wextra'],
    build_by_default: false,
    install: false,
)
test(
    'decrypt fd',
    find_program('sh'),
    args: files('tests/unit/decrypt_fd_fixtures.sh') + [decrypt_fd_test],
)

pinentry_unit_tests = executable(
    'methuselah-pinentry-unit-tests',
    files('src/assuan_text.cpp', 'tests/unit/pinentry_test.cpp'),
    include_directories: include_directories('include'),
    cpp_args: ['-Wall', '-Wextra'],
    build_by_default: false,
    install: false,
)
test('pinentry dialog text', pinentry_unit_tests)
