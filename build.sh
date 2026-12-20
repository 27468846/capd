#!/bin/sh
# 有 NDK 时本地编译
set -e
NDK=${NDK:-$ANDROID_NDK_HOME}
[ -z "$NDK" ] && { echo "设 NDK 环境变量"; exit 1; }
export PATH="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
for t in aarch64-linux-android21 armv7a-linux-androideabi21 x86_64-linux-android21; do
  ${t}-clang++ -std=c++11 -O2 -static -s -o capd-${t} capd.cpp -pthread
  echo "built capd-${t}"
done
