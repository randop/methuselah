# Building project

### Dependencies
```bash
# For debian-based
apt install \
  build-essential \
  pkg-config \
  git \
  meson \
  ninja-build \
  cmake \
  libgpgme-dev \
  libgpg-error-dev \
  libassuan-dev \
  libsodium-dev \
  libasound2-dev \
  libx11-dev \
  libgl-dev \
  libxrandr-dev \
  libxinerama-dev \
  libxcursor-dev \
  libxi-dev

# For Artix/Arch
pacman -Syy \
  base-devel \
  meson \
  cmake \
  pkgconfig \
  git \
  alsa-lib \
  mesa \
  gpgme \
  libxi \
  libassuan \
  libsodium \
  xorg-xrandr \
  libxinerama \
  libxcursor
```

Meson 1.0.1 or newer is required to build; `scripts/format.sh` requires
Meson 1.5 or newer and `clang-format`.

libsodium 1.0.22 or newer is required, built as a static library
(`libsodium.a`). If your distribution does not supply it, run the local
dependency setup from the repository root:

```bash
./scripts/deps.sh
./scripts/compile.sh
```

The setup script also installs the Boost and builds the GPG dependencies. It installs
libsodium 1.0.22 under `$HOME/opt/libsodium/current` with
`--enable-static --disable-shared` and links its `libsodium.pc` into
`$HOME/.local/lib/pkgconfig`. The compile script adds that directory to
`PKG_CONFIG_PATH` so Meson can find the local archive through pkg-config.
If `.build` was already configured with a different installation, recreate
it so Meson detects the new dependency.

Methuselah requires Boost 1.92.0 or newer, with static libraries.
If your distribution ships an older version, run `./scripts/deps.sh` or
build the required libraries from the [official Boost release](https://github.com/boostorg/boost/releases/tag/boost-1.92.0):

```bash
curl -fLO https://github.com/boostorg/boost/releases/download/boost-1.92.0/boost-1.92.0-b2-nodocs.tar.gz
tar -xzf boost-1.92.0-b2-nodocs.tar.gz
cd boost-1.92.0
./bootstrap.sh --prefix="$HOME/opt/boost/current"
./b2 --with-atomic --with-filesystem --with-container --with-context \
  threading=multi variant=release link=static install
cd ..
export BOOST_ROOT="$HOME/opt/boost/current"
```

Keep `BOOST_ROOT` set when configuring and building with a local installation
so Meson can find the headers and static libraries. No Boost installation is
needed at run time.

### Tests

The unit tests need neither raylib nor GPG, except the decrypt test, which
needs `gpg` and `gpgconf`. They are not built by default:

```bash
meson compile -C .build methuselah-unit-tests methuselah-docker-unit-tests methuselah-decrypt-fd-test
meson test -C .build
```

Run them as a normal user, from a build directory whose ancestors are owned by
you or root and are not writable by others. Otherwise the trust-policy checks
print `SKIP` (as root, or in a directory under `/tmp`) and do not run.

### Sanitizers

Build the tests with AddressSanitizer, UndefinedBehaviorSanitizer and
LeakSanitizer in a separate build directory:

```bash
meson setup .build-san -Dbuildtype=debugoptimized -Db_lto=false \
  -Db_sanitize=address,undefined
meson compile -C .build-san methuselah-unit-tests methuselah-docker-unit-tests methuselah-decrypt-fd-test
meson test -C .build-san
```
