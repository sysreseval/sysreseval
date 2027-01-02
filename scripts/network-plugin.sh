#!/bin/bash
# Install the Kathara network plugin that knows the switch types (hub, switch, managed switch) and the
# cable in place of the stock kathara/katharanp_vde:<arch>.  Run as root or as a member of the docker
# group.
#
# The plugin is downloaded from Docker Hub ($NETWORK_PLUGIN_IMAGE) when it is published there,
# built from the sources of $NETWORK_PLUGIN_REPO otherwise or with BUILD=1 (needs docker with
# buildx, git and python3).  Nothing is done when the installed plugin is already the build of
# this version of SRE: its KATHARA_PLUGIN_VERSION is PLUGIN_VERSION below and it has the cable
# (FORCE=1 installs it again); an earlier build is replaced.  The script refuses to run while a
# Kathara network exists, since the installed plugin is removed first.
#
# The published plugin is asked for by its digest, written below: for a tag, the registry mirror of a
# site may go on giving the build it already has.  After a new build is published, write its digests
# and its version here, its amd64 digest and its version in scripts/etc/kvm-guest/sre-kvm-provision,
# and its version in network_plugin_version of src/SRE/params.py.  Another NETWORK_PLUGIN_IMAGE is
# taken by its tag, the architecture.
#
# `make network-plugin` runs it from a checkout; the Debian package installs it as
# /usr/sbin/sysreseval-network-plugin.  Only labs with 'switch' / 'managed' networks need it; without it
# a 'cable' is a hub.  It is a hub too on a Docker before 28 (the docker.io of Debian 13 is 26.1.5),
# whatever the plugin: that Docker asks the plugin to join a network before the network namespace of
# the machine exists, and a cable is made from it.  The script warns about it and installs the
# plugin all the same, for the switches.
set -e

: "${NETWORK_PLUGIN_REPO:=https://github.com/emotchane/NetworkPlugin.git}"
: "${NETWORK_PLUGIN_BRANCH:=main}"
: "${NETWORK_PLUGIN_NAME:=kathara/katharanp_vde}"
PUBLISHED_IMAGE=sysreseval/katharanp_vde
DIGEST_AMD64=sha256:c81d6d2308b13847237e955e7950b5ae0441cf09b5789388a6a7ca6c9c5051bf
DIGEST_ARM64=sha256:fd690753d1df654054fdaf98239e91a64f2c07975f2dd03d07c8ca0a9e2f10d5
PLUGIN_VERSION=3
# the first Docker the plugin makes a cable on, and the minor number of its API (1.48): cable_docker_version
# and cable_docker_api of src/SRE/params.py
CABLE_DOCKER=28
CABLE_DOCKER_API=48
: "${NETWORK_PLUGIN_IMAGE:=$PUBLISHED_IMAGE}"
: "${NETWORK_PLUGIN_MODES_ENV:=KATHARA_SWITCH_MODES}"
: "${NETWORK_PLUGIN_VERSION_ENV:=KATHARA_PLUGIN_VERSION}"
: "${NETWORK_PLUGIN_DIR:=}"      # where the sources are cloned for a build (default: a temporary directory)
: "${FORCE:=}"
: "${BUILD:=}"

case "${1:-}" in
    -h|--help)
        sed -n '2,/^set -e$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
        echo "usage: $(basename "$0")    environment: FORCE=1 (install again), BUILD=1 (build from the sources)"
        exit 0;;
esac

case "$(uname -m)" in
    x86_64) arch=amd64; digest=$DIGEST_AMD64;;
    aarch64|arm64) arch=arm64; digest=$DIGEST_ARM64;;
    *) echo "ERROR: unsupported architecture $(uname -m)"; exit 1;;
esac
plugin="$NETWORK_PLUGIN_NAME:$arch"
docker info >/dev/null 2>&1 || { echo "ERROR: the Docker daemon is not reachable"; exit 1; }
is_current() {
    # `cable` is the last mode added: a build that has it has the others; the environment is
    # printed as [NAME=value NAME=value]
    env=$(docker plugin inspect "$plugin" --format '{{.Settings.Env}}' 2>/dev/null) || return 1
    echo "$env" | grep -q "$NETWORK_PLUGIN_MODES_ENV=[a-z,]*cable" \
        && echo "$env" | grep -Eq "(^|[[ ])$NETWORK_PLUGIN_VERSION_ENV=$PLUGIN_VERSION([] ]|\$)"
}
# after the plugin is installed: what this Docker makes of it
warn_old_docker() {
    version=$(docker version --format '{{.Server.APIVersion}} {{.Server.Version}}' 2>/dev/null) || return 0
    minor=${version%% *}
    case "$minor" in 1.*) minor=${minor#1.};; *) return 0;; esac
    case "$minor" in ''|*[!0-9]*) return 0;; esac
    [ "$minor" -lt "$CABLE_DOCKER_API" ] || return 0
    {
        echo "WARNING: Docker ${version#* } is too old for the cables of this plugin, which need Docker $CABLE_DOCKER or later."
        echo "  The labs start, and their switches work, but each cable is a hub: a machine does not see the"
        echo "  interface at the other end go down.  For real cables, install a later Docker (the packages"
        echo "  docker-ce and docker-ce-cli of docker.com) or use the Podman engine: see \"Docker $CABLE_DOCKER or later for"
        echo "  the cables\" in the installation guide."
    } >&2
}
if [ -z "$FORCE" ] && is_current; then
    docker plugin enable "$plugin" >/dev/null 2>&1 || true
    echo "Network plugin $plugin is already the build $PLUGIN_VERSION, with the switch types and the cable"
    warn_old_docker
    exit 0
fi
networks=$(docker network ls -q --filter "driver=$plugin" | wc -l)
if [ "$networks" -ne 0 ]; then
    echo "ERROR: $networks network(s) use $plugin: stop the running projects first (sre wipe)"
    exit 1
fi
docker plugin rm -f "$plugin" >/dev/null 2>&1 || true
if [ -z "$BUILD" ]; then
    image="$NETWORK_PLUGIN_IMAGE:$arch"
    [ "$NETWORK_PLUGIN_IMAGE" != "$PUBLISHED_IMAGE" ] || image="$PUBLISHED_IMAGE@$digest"
    if docker plugin install --grant-all-permissions --alias "$plugin" "$image" && is_current; then
        echo "Network plugin $plugin installed from $image (build $PLUGIN_VERSION): hub, switch, managed switch and cable"
        warn_old_docker
        exit 0
    fi
    echo "No usable plugin published as $image: building it from the sources"
    docker plugin rm -f "$plugin" >/dev/null 2>&1 || true
fi
builddir="$NETWORK_PLUGIN_DIR"
[ -n "$builddir" ] || builddir="$(mktemp -d)"
rm -rf "$builddir"
mkdir -p "$(dirname "$builddir")"
git clone --depth 1 --branch "$NETWORK_PLUGIN_BRANCH" "$NETWORK_PLUGIN_REPO" "$builddir"
build="make -C $builddir/vde all_$arch PLUGIN_NAME=$NETWORK_PLUGIN_NAME"
echo "Building $plugin (a few minutes)"
if [ -t 0 ]; then $build; else script -qefc "$build" /dev/null; fi
docker plugin enable "$plugin"
rm -rf "$builddir"
is_current || { echo "ERROR: $plugin does not advertise the cable in $NETWORK_PLUGIN_MODES_ENV and the build $PLUGIN_VERSION in $NETWORK_PLUGIN_VERSION_ENV"; exit 1; }
echo "Network plugin $plugin built and installed (build $PLUGIN_VERSION): hub, switch, managed switch and cable"
warn_old_docker
