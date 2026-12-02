#!/bin/sh

# exit on error, error on unset variables
set -eu

OPT_PREFIX=$HOME/opt

if [ ! -d "${OPT_PREFIX}" ]; then
  mkdir -p ${OPT_PREFIX}
else
  echo "${OPT_PREFIX} directory: OK"
fi

LOCAL_PKGCONFIG=${HOME}/.local/lib/pkgconfig
if [ ! -d "${LOCAL_PKGCONFIG}" ]; then
  mkdir -p ${LOCAL_PKGCONFIG}
fi

LOCAL_BIN=${HOME}/.local/bin
if [ ! -d "${LOCAL_BIN}" ]; then
  mkdir -p ${LOCAL_BIN}
fi

if [ -n "${PKG_CONFIG_PATH+set}" ]; then
  export PKG_CONFIG_PATH="${LOCAL_PKGCONFIG}:${PKG_CONFIG_PATH}"
else
  export PKG_CONFIG_PATH=$LOCAL_PKGCONFIG
fi

# ---------------------------------------------------------------------------
# Boost
# ---------------------------------------------------------------------------
BOOST_VERSION=1.92.0
BOOST_STRING=boost-${BOOST_VERSION}
BOOST_ARCHIVE=${BOOST_STRING}-b2-nodocs.tar.gz
BOOST_ROOT=${OPT_PREFIX}/boost/current

boost_is_compatible() {
  for module in atomic filesystem container context; do
    [ -f "${BOOST_ROOT}/lib/libboost_${module}.a" ] || return 1
  done
  [ -f "${BOOST_ROOT}/include/boost/version.hpp" ] || return 1
  awk -v version="${BOOST_VERSION}" '
    BEGIN {
      split(version, parts, ".")
      minimum = parts[1] * 100000 + parts[2] * 100 + parts[3]
    }
    $1 == "#define" && $2 == "BOOST_VERSION" && $3 ~ /^[0-9]+$/ {
      compatible = ($3 + 0 >= minimum)
    }
    END { exit !compatible }
  ' "${BOOST_ROOT}/include/boost/version.hpp"
}

if boost_is_compatible; then
  echo "boost: OK"
else
  mkdir -p "${BOOST_ROOT}"
  echo "Downloading boost $BOOST_VERSION ..."
  wget --no-config -c --timeout=30 --tries=5 -P "${OPT_PREFIX}/boost/" "https://github.com/boostorg/boost/releases/download/${BOOST_STRING}/${BOOST_ARCHIVE}"
  cd "${OPT_PREFIX}/boost"
  echo "Extracting boost $BOOST_VERSION archive..."
  tar xzf "${BOOST_ARCHIVE}"
  cd "${OPT_PREFIX}/boost/${BOOST_STRING}"
  echo "Processing boost $BOOST_VERSION bootstrap..."
  ./bootstrap.sh --prefix="${BOOST_ROOT}"
  echo "Compiling boost..."
  ./b2 \
    -j"$(nproc)" threading=multi variant=release link=static install
  if ! boost_is_compatible; then
    echo "Boost installation is incomplete: ${BOOST_ROOT}" >&2
    exit 1
  fi
fi

export BOOST_ROOT

if [ -n "${CMAKE_PREFIX_PATH+set}" ]; then
  CMAKE_PREFIX_PATH="${OPT_PREFIX}/boost/current:${CMAKE_PREFIX_PATH}"
else
  CMAKE_PREFIX_PATH="${OPT_PREFIX}/boost/current"
fi
export CMAKE_PREFIX_PATH

# ---------------------------------------------------------------------------
# libgpg-error (gpgrt) 1.61
# ---------------------------------------------------------------------------
GPG_ERROR_VERSION=1.61
GPG_ERROR_TAG=libgpg-error-1.61
if [ ! -f "${OPT_PREFIX}/libgpg-error/current/lib/libgpg-error.a" ]; then
  echo "Compiling libgpg-error ${GPG_ERROR_VERSION} ..."
  mkdir -p ${OPT_PREFIX}/libgpg-error/current
  rm -rf ${OPT_PREFIX}/libgpg-error/current/*
  rm -rf ${OPT_PREFIX}/libgpg-error/${GPG_ERROR_VERSION}
  git clone -b ${GPG_ERROR_TAG} https://github.com/gpg/libgpg-error.git \
    ${OPT_PREFIX}/libgpg-error/${GPG_ERROR_VERSION}
  rm -rf ${OPT_PREFIX}/libgpg-error/${GPG_ERROR_VERSION}/.git
  rm -rf ${OPT_PREFIX}/libgpg-error/${GPG_ERROR_VERSION}/.github
  cd ${OPT_PREFIX}/libgpg-error/${GPG_ERROR_VERSION}
  ./autogen.sh
  ./configure \
    --prefix=${OPT_PREFIX}/libgpg-error/current \
    --enable-static \
    --disable-shared \
    --disable-nls \
    --disable-doc \
    --disable-languages
  make -j$(nproc)
  make install
  rm -f ${LOCAL_PKGCONFIG}/gpg-error.pc
  echo "Checking compiled libgpg-error..." &&
    file ${OPT_PREFIX}/libgpg-error/current/lib/libgpg-error.a
else
  echo "libgpg-error: OK"
fi

if [ ! -f "${LOCAL_PKGCONFIG}/gpg-error.pc" ]; then
  ln -sv ${OPT_PREFIX}/libgpg-error/current/lib/pkgconfig/gpg-error.pc \
    ${LOCAL_PKGCONFIG}/gpg-error.pc
fi
export CMAKE_PREFIX_PATH="${OPT_PREFIX}/libgpg-error/current${CMAKE_PREFIX_PATH:+:${CMAKE_PREFIX_PATH}}"
export PKG_CONFIG_PATH="${OPT_PREFIX}/libgpg-error/current/lib/pkgconfig:${PKG_CONFIG_PATH}"

# ---------------------------------------------------------------------------
# libassuan 3.0.2
# ---------------------------------------------------------------------------
LIBASSUAN_VERSION=3.0.2
LIBASSUAN_TAG=libassuan-3.0.2
if [ ! -f "${OPT_PREFIX}/libassuan/current/lib/libassuan.a" ]; then
  echo "Compiling libassuan ${LIBASSUAN_VERSION} ..."
  mkdir -p ${OPT_PREFIX}/libassuan/current
  rm -rf ${OPT_PREFIX}/libassuan/current/*
  rm -rf ${OPT_PREFIX}/libassuan/${LIBASSUAN_VERSION}
  git clone -b ${LIBASSUAN_TAG} https://github.com/gpg/libassuan.git \
    ${OPT_PREFIX}/libassuan/${LIBASSUAN_VERSION}
  rm -rf ${OPT_PREFIX}/libassuan/${LIBASSUAN_VERSION}/.git
  rm -rf ${OPT_PREFIX}/libassuan/${LIBASSUAN_VERSION}/.github
  cd ${OPT_PREFIX}/libassuan/${LIBASSUAN_VERSION}
  ./autogen.sh
  ./configure \
    --prefix=${OPT_PREFIX}/libassuan/current \
    --enable-static \
    --disable-shared \
    --disable-doc \
    --with-libgpg-error-prefix=${OPT_PREFIX}/libgpg-error/current
  make -j$(nproc)
  make install
  rm -f ${LOCAL_PKGCONFIG}/libassuan.pc
  echo "Checking compiled libassuan..." &&
    file ${OPT_PREFIX}/libassuan/current/lib/libassuan.a
else
  echo "libassuan: OK"
fi

if [ ! -f "${LOCAL_PKGCONFIG}/libassuan.pc" ]; then
  ln -sv ${OPT_PREFIX}/libassuan/current/lib/pkgconfig/libassuan.pc \
    ${LOCAL_PKGCONFIG}/libassuan.pc
fi
export CMAKE_PREFIX_PATH="${OPT_PREFIX}/libassuan/current:${CMAKE_PREFIX_PATH}"
export PKG_CONFIG_PATH="${OPT_PREFIX}/libassuan/current/lib/pkgconfig:${PKG_CONFIG_PATH}"

# Adjust PATH to avoid system libgpg-error conflicts
export PATH="${OPT_PREFIX}/libgpg-error/current/bin:$PATH"

# ---------------------------------------------------------------------------
# gpgme
# ---------------------------------------------------------------------------
GPGME_VERSION=2.3.1
GPGME_TAG=gpgme-2.3.1
GPGME_PC=${OPT_PREFIX}/gpgme/current/lib/pkgconfig/gpgme.pc
if [ ! -f "${OPT_PREFIX}/gpgme/current/lib/libgpgme.a" ] ||
  [ ! -f "${GPGME_PC}" ] ||
  ! pkg-config --atleast-version="${GPGME_VERSION}" "${GPGME_PC}"; then
  echo "Compiling gpgme ${GPGME_VERSION} ..."
  mkdir -p ${OPT_PREFIX}/gpgme/current
  rm -rf ${OPT_PREFIX}/gpgme/current/*
  rm -rf ${OPT_PREFIX}/gpgme/${GPGME_VERSION}
  git clone -b ${GPGME_TAG} https://github.com/gpg/gpgme.git \
    ${OPT_PREFIX}/gpgme/${GPGME_VERSION}
  rm -rf ${OPT_PREFIX}/gpgme/${GPGME_VERSION}/.git
  rm -rf ${OPT_PREFIX}/gpgme/${GPGME_VERSION}/.github
  cd ${OPT_PREFIX}/gpgme/${GPGME_VERSION}
  ./autogen.sh
  ./configure \
    --prefix=${OPT_PREFIX}/gpgme/current \
    --enable-static \
    --disable-shared \
    --enable-languages= \
    --disable-gpg-test \
    --disable-gpgsm-test \
    --disable-g13-test \
    --disable-gpgconf-test \
    --with-libgpg-error-prefix=${OPT_PREFIX}/libgpg-error/current \
    --with-libassuan-prefix=${OPT_PREFIX}/libassuan/current \
    MAKEINFO=true
  make -j$(nproc)
  make install
  rm -f "${LOCAL_PKGCONFIG}/gpgme.pc"
  echo "Checking compiled gpgme..." &&
    file ${OPT_PREFIX}/gpgme/current/lib/libgpgme.a
else
  echo "gpgme: OK"
fi

if [ ! -f "${LOCAL_PKGCONFIG}/gpgme.pc" ]; then
  ln -sv "${GPGME_PC}" "${LOCAL_PKGCONFIG}/gpgme.pc"
fi
export CMAKE_PREFIX_PATH="${OPT_PREFIX}/gpgme/current:${CMAKE_PREFIX_PATH}"
export PKG_CONFIG_PATH="${OPT_PREFIX}/gpgme/current/lib/pkgconfig:${PKG_CONFIG_PATH}"

# ---------------------------------------------------------------------------
# libsodium 1.0.22
# ---------------------------------------------------------------------------
LIBSODIUM_VERSION=1.0.22
LIBSODIUM_TAG=1.0.22-RELEASE
if [ ! -f "${OPT_PREFIX}/libsodium/current/lib/libsodium.a" ]; then
  echo "Compiling libsodium ${LIBSODIUM_VERSION} ..."
  mkdir -p ${OPT_PREFIX}/libsodium/current
  rm -rf "${OPT_PREFIX}/libsodium/current/"*
  rm -rf "${OPT_PREFIX}/libsodium/${LIBSODIUM_VERSION}"
  git clone -b ${LIBSODIUM_TAG} https://github.com/jedisct1/libsodium.git \
    ${OPT_PREFIX}/libsodium/${LIBSODIUM_VERSION}
  rm -rf ${OPT_PREFIX}/libsodium/${LIBSODIUM_VERSION}/.git
  rm -rf ${OPT_PREFIX}/libsodium/${LIBSODIUM_VERSION}/.github
  cd ${OPT_PREFIX}/libsodium/${LIBSODIUM_VERSION}
  ./autogen.sh
  ./configure \
    --prefix=${OPT_PREFIX}/libsodium/current \
    --enable-static \
    --disable-shared
  make -j$(nproc)
  make install
  rm -f ${LOCAL_PKGCONFIG}/libsodium.pc
  echo "Checking compiled libsodium..." &&
    file ${OPT_PREFIX}/libsodium/current/lib/libsodium.a
else
  echo "libsodium: OK"
fi

if [ ! -f "${LOCAL_PKGCONFIG}/libsodium.pc" ]; then
  ln -sv ${OPT_PREFIX}/libsodium/current/lib/pkgconfig/libsodium.pc \
    ${LOCAL_PKGCONFIG}/libsodium.pc
fi
export CMAKE_PREFIX_PATH="${OPT_PREFIX}/libsodium/current:${CMAKE_PREFIX_PATH}"
export PKG_CONFIG_PATH="${OPT_PREFIX}/libsodium/current/lib/pkgconfig:${PKG_CONFIG_PATH}"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
echo "=== methuselah dependencies ready ==="
echo "PKG_CONFIG_PATH: $PKG_CONFIG_PATH"
echo "CMAKE_PREFIX_PATH: $CMAKE_PREFIX_PATH"
echo ""
echo "Versions (pkg-config):"
pkg-config --modversion gpg-error 2>/dev/null || echo "  gpg-error: (not found)"
pkg-config --modversion libassuan 2>/dev/null || echo "  libassuan: (not found)"
pkg-config --modversion gpgme 2>/dev/null || echo "  gpgme: (not found)"
pkg-config --modversion libsodium 2>/dev/null || echo "  libsodium: (not found)"
echo ""
echo "Static libraries:"
ls -1 ${OPT_PREFIX}/libgpg-error/current/lib/libgpg-error.a \
  ${OPT_PREFIX}/libassuan/current/lib/libassuan.a \
  ${OPT_PREFIX}/gpgme/current/lib/libgpgme.a \
  ${OPT_PREFIX}/libsodium/current/lib/libsodium.a 2>/dev/null || true
