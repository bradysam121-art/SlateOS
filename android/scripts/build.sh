#!/usr/bin/env bash
#
# Build Slate OS's Android edition (AOSP 8.1, slate_k93-userdebug).
#
#   android/scripts/build.sh sync      fetch AOSP android-8.1.0_r81 (about 39 GB, shallow)
#   android/scripts/build.sh image     the build container (android/docker)
#   android/scripts/build.sh prepare   put device/slate/k93 and our patches into the tree
#   android/scripts/build.sh build     prepare, then `make` in the container
#   android/scripts/build.sh shell     a shell in the container, lunch done
#   android/scripts/build.sh make ...  any make goal in the container
#
# AOSP= is the source tree (default /mnt/development/SlateAndroid/aosp: outside
# the repository, it is 39 GB of source and as much again built).  JOBS=
# defaults to six of this machine's eight threads.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"     # android/
AOSP="${AOSP:-/mnt/development/SlateAndroid/aosp}"
IMAGE="${IMAGE:-slate-android-build:latest}"
TAG="${TAG:-android-8.1.0_r81}"
JOBS="${JOBS:-6}"
LUNCH="${LUNCH:-slate_k93-userdebug}"
CCACHE="${CCACHE:-$(dirname "$AOSP")/ccache}"
MESA_OUT="${MESA_OUT:-$(dirname "$AOSP")/mesa/out}"       # android/gpu/build.sh

say()  { printf '==> %s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

# docker as this user: in the docker group, or through `sg docker` when the
# login session predates the group
dock() {
    if docker info >/dev/null 2>&1; then docker "$@"
    else sg docker -c "docker $(printf '%q ' "$@")"; fi
}

cmd_sync() {
    mkdir -p "$AOSP"; cd "$AOSP"
    local repo="$(dirname "$AOSP")/bin/repo"
    if [ ! -x "$repo" ]; then
        mkdir -p "$(dirname "$repo")"
        curl -sSf -o "$repo" https://storage.googleapis.com/git-repo-downloads/repo
        chmod +x "$repo"
    fi
    [ -d .repo ] || python3 "$repo" init -u https://android.googlesource.com/platform/manifest \
        -b "$TAG" --depth=1 -g all,-notdefault,-darwin,-mips </dev/null
    python3 "$repo" sync -c -j8 --no-tags --no-clone-bundle --optimized-fetch
}

cmd_image() { dock build -t "$IMAGE" "$HERE/docker"; }

# Our device tree is copied in (the build's finder does not follow a
# symlink); each patch goes into its project with git, and one that is
# already in is left alone.
cmd_prepare() {
    [ -f "$AOSP/build/envsetup.sh" ] || fail "no AOSP tree at $AOSP -- $0 sync"
    say "device/slate/k93"
    mkdir -p "$AOSP/device/slate"
    rsync -a --delete --exclude /gpu/prebuilt "$HERE/device/slate/k93/" "$AOSP/device/slate/k93/"
    # the GPU driver, if android/gpu/build.sh has built it (device.mk: without
    # it the image is the one with software GL only)
    rm -rf "$AOSP/device/slate/k93/gpu/prebuilt"
    if [ -f "$MESA_OUT/vendor/lib/egl/libEGL_mesa.so" ]; then
        say "the GPU driver from $MESA_OUT"
        mkdir -p "$AOSP/device/slate/k93/gpu/prebuilt"
        cp -a "$MESA_OUT/vendor/lib" "$AOSP/device/slate/k93/gpu/prebuilt/"
        # Mesa's licence notice: AOSP's own collection does not know Mesa
        [ -f "$MESA_OUT/vendor/etc/NOTICE.mesa.txt" ] || fail "no $MESA_OUT/vendor/etc/NOTICE.mesa.txt -- run android/gpu/notice.sh"
        mkdir -p "$AOSP/device/slate/k93/gpu/prebuilt/etc"
        cp "$MESA_OUT/vendor/etc/NOTICE.mesa.txt" "$AOSP/device/slate/k93/gpu/prebuilt/etc/"
    else
        say "no GPU driver in $MESA_OUT (android/gpu/build.sh): an image with software GL"
    fi
    say "patches"
    ( cd "$HERE/patches" && find . -name '*.patch' | sort ) | while read -r p; do
        proj=$(dirname "${p#./}")
        [ -d "$AOSP/$proj/.git" ] || [ -e "$AOSP/$proj/.git" ] || fail "no project $proj in $AOSP for $p"
        if git -C "$AOSP/$proj" apply --reverse --check "$HERE/patches/$p" 2>/dev/null; then
            echo "    in already: $p"
        else
            git -C "$AOSP/$proj" apply --check "$HERE/patches/$p" || fail "$p does not apply to $proj"
            git -C "$AOSP/$proj" apply "$HERE/patches/$p"
            echo "    applied:    $p"
        fi
    done
}

in_container() {
    mkdir -p "$CCACHE"
    local tty=(); [ -t 0 ] && tty=(-it)
    # DETACH=1: the build as a named container of its own (slate-aosp-build),
    # which outlives the shell that started it; `docker logs -f` follows it
    # and `docker wait` gives its status.
    local mode=(--rm)
    if [ "${DETACH:-0}" = 1 ]; then
        dock rm -f slate-aosp-build >/dev/null 2>&1 || true
        mode=(-d --name slate-aosp-build); tty=()
    fi
    # DOCKER_CPUS= / DOCKER_MEMORY= (/ DOCKER_SWAP=, memory and swap
    # together): hard limits, for a build beside something that needs the
    # machine (a game).  `nice` on docker would not reach the container.
    local limits=()
    [ -n "${DOCKER_CPUS:-}" ] && limits+=(--cpus "$DOCKER_CPUS")
    [ -n "${DOCKER_MEMORY:-}" ] && limits+=(--memory "$DOCKER_MEMORY" \
        --memory-swap "${DOCKER_SWAP:-$DOCKER_MEMORY}")
    [ -n "${DOCKER_CPUS:-}${DOCKER_MEMORY:-}" ] && limits+=(--blkio-weight 10)
    dock run "${mode[@]}" ${tty[@]+"${tty[@]}"} ${limits[@]+"${limits[@]}"} \
        --user "$(id -u):$(id -g)" \
        -v "$AOSP":/aosp -v "$CCACHE":/ccache -w /aosp \
        -e USE_CCACHE=1 -e CCACHE_DIR=/ccache -e JOBS="$JOBS" -e LUNCH="$LUNCH" \
        -e JACK_SERVER_VM_ARGUMENTS="-Dfile.encoding=UTF-8 -XX:+TieredCompilation -Xmx4g" \
        "$IMAGE" bash -c "$1"
}

cmd_make() {
    in_container "prebuilts/misc/linux-x86/ccache/ccache -M 30G >/dev/null; source build/envsetup.sh >/dev/null && lunch \$LUNCH >/dev/null && make -j\$JOBS $*"
}

case "${1:-}" in
    sync)    cmd_sync ;;
    image)   cmd_image ;;
    prepare) cmd_prepare ;;
    build)   cmd_prepare; cmd_make ;;
    make)    shift; cmd_make "$@" ;;
    shell)   in_container "source build/envsetup.sh && lunch \$LUNCH && exec bash" ;;
    *) sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
