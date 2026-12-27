#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -m)" != arm64 || ! -x /Library/Developer/CommandLineTools/usr/libexec/swift/pm/swiftpm-testing-helper ]]; then
    echo "This script needs macOS arm64 and Command Line Tools with Swift Testing."
    exit 1
fi
tmp="$(mktemp -d /private/tmp/claudeguard.XXXXXXXX)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/user" "$tmp/tmp"
/usr/bin/rsync -a --delete --exclude '.build' --exclude '.git' --exclude '*.app' --exclude 'dist' ./ "$tmp/code/"
cd "$tmp/code"
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME="$tmp/user" CFFIXED_USER_HOME="$tmp/user" TMPDIR="$tmp/tmp/" XDG_CACHE_HOME="$tmp/user/Library/Caches" CLANG_MODULE_CACHE_PATH="$tmp/user/Library/Caches/clang" SWIFTPM_MODULECACHE_OVERRIDE="$tmp/user/Library/Caches/Modules" LC_ALL=en_US.UTF-8
f=/Library/Developer/CommandLineTools/Library/Developer/Frameworks
args=(--disable-xctest --enable-swift-testing --disable-automatic-resolution -j 4 -Xswiftc -load-plugin-library -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib -Xswiftc -F -Xswiftc "$f" -Xlinker -F -Xlinker "$f" -Xlinker -rpath -Xlinker "$f" -Xlinker -rpath -Xlinker "/Library/Developer/CommandLineTools/Library/Developer/usr/lib")
swift build --build-tests "${args[@]}"
ct="$(cd "$(getconf DARWIN_USER_TEMP_DIR)" && pwd -P)"
cat > "$tmp/tests.sb" <<SB
(version 1)
(allow default)
(deny network*)
(allow network-inbound network-bind (local ip "localhost:*"))
(allow network-outbound (remote ip "localhost:*"))
(deny file-write*)
(allow file-write* (subpath "$tmp") (subpath "$ct") (literal "/dev/null") (literal "/dev/tty") (literal "/dev/stdout") (literal "/dev/stderr"))
(deny file-read* (subpath "/Users"))
(deny signal)
(allow signal (target same-sandbox))
(deny process-info*)
(allow process-info* (target same-sandbox))
(allow process-info-listpids)
SB
bundle="$PWD/.build/arm64-apple-macosx/debug/ClaudeGuardPackageTests.xctest/Contents/MacOS/ClaudeGuardPackageTests"
/usr/bin/sandbox-exec -f "$tmp/tests.sb" /Library/Developer/CommandLineTools/usr/libexec/swift/pm/swiftpm-testing-helper --test-bundle-path "$bundle" --testing-library swift-testing --no-parallel

"$PWD/.build/debug/ClaudeGuard" check-isolation
