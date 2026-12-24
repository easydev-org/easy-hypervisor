#!/bin/sh
# C++ driver for the x86_64-unknown-linux-musl target: reuse musl-gcc's headers/ABI in C++ mode.
# OpenH264 is compiled with -fno-exceptions -fno-rtti (set via CXXFLAGS in .cargo/config.toml);
# the remaining C++ runtime symbols come from ctrl::cxx_shim, so no libstdc++ is needed.
exec x86_64-linux-musl-gcc -x c++ "$@"
