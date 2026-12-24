ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval

#
# Mobile networks image (the lab lab/sre/_DRAFT_misc/5g-core.py: a 5G standalone core and its simulated radio
# access network), on top of init13.  Nothing of it is packaged by Debian 13:
#
#   - Open5GS, the 5G core: the twelve packages of the 5G network functions (NRF, SCP, AMF, SMF, UPF, AUSF,
#     UDM, UDR, PCF, NSSF, BSF and the shared libraries) from the project's OBS repository
#     (home:acetcom:open5gs:latest, Debian_13), pinned by version; the repository key is checked by its
#     fingerprint.  Configuration in /etc/open5gs/<function>.yaml, units open5gs-<function>d, logs in
#     /var/log/open5gs/, daemons run by the user open5gs.  The 4G functions (MME, HSS, SGW, PCRF) and the SEPP
#     are left out.  open5gs-dbctl, the subscriber tool, is in no package: /usr/local/bin/open5gs-dbctl is the
#     script of the source tree at the same tag.
#   - MongoDB, the subscriber database of Open5GS: mongodb-org-server (mongod, unit mongod, /etc/mongod.conf,
#     data in /var/lib/mongodb) and mongodb-mongosh (the shell open5gs-dbctl runs), the .deb of
#     repo.mongodb.org, pinned by SHA-256.  The WiredTiger cache is set to 256 MB (by default it follows the
#     memory of the host, which a lab machine sees whole).
#   - UERANSIM, the gNB and UE simulator, built from its sources (pinned by SHA-256): nr-gnb, nr-ue, nr-cli,
#     nr-binder and libdevbnd.so in /usr/local/bin, the sample configurations for Open5GS as
#     /etc/ueransim/gnb.yaml and /etc/ueransim/ue.yaml (kept untouched in /usr/share/doc/ueransim), the units
#     ueransim-gnb, ueransim-ue and ueransim-ue@<name> (/etc/ueransim/<name>.yaml), and its Wireshark dissector
#     of the simulated radio link (RLS) among tshark's Lua plugins.
#
# About 650 MB above init13, nearly all of it MongoDB (the server 314 MB, mongosh 290 MB).  amd64 only: neither
# the OBS repository nor MongoDB's repository for Debian has an arm64 build.  mongod needs a processor with AVX.
#
# No service starts by itself when the entrypoint is /sbin/init (the lab's states or the students start them:
# the links the Open5GS packages make are removed).  The package of the UPF enables systemd-networkd, which
# creates the TUN device ogstun from /etc/systemd/network/99-open5gs.netdev and .network: it is disabled again
# here (a lab machine gets its interfaces from the lab), the two files are kept: starting the UPF starts
# systemd-networkd (its unit wants it), which creates ogstun.  The .netdev file is written again with the user
# open5gs as owner of the device: the UPF runs as that user without CAP_NET_ADMIN, and since Linux 6.12 such a
# process can no longer attach to a persistent TUN device that has no owner (the UPF then ends at once with
# "tun_open(dev:ogstun) failed").  /etc/iproute2/rt_tables is created from /usr/share/iproute2/rt_tables: nr-ue
# opens it to name the routing table of each PDU session, and Debian 13 no longer ships it under /etc.
#
# SCTP (N2) needs the sctp module of the host, loaded on demand by the first SCTP socket; the UPF and the UEs
# need /dev/net/tun, hence privileged machines.
#
# Without access to the three download sites, the files dropped in cache/ are used (see cache/README).
#
#   _machine_specs = {
#        'amf': {"privileged": True,
#                "entrypoint": "/sbin/init",
#                "image": sre_docker_image("mobile13")},
#       .....
#   }
#

# UERANSIM, built apart: the compiler and the development files stay out of the image
FROM ${NAMESPACE}/init13:${PARENT_VERSION} AS ueransim
ARG DEBIAN_FRONTEND="noninteractive"
ARG UERANSIM_VERSION=3.4.0
ARG UERANSIM_SHA256=8bd013ee6f3594b92b3cb1ddc047612706e08b25b0fdce1d906d94cb61c610ad
RUN --mount=type=bind,source=cache,target=/cache \
    set -e; \
    apt-get update; \
    apt-get install -y --no-install-recommends cmake make gcc g++ libsctp-dev; \
    mkdir -p /build /out/bin /out/config /out/tools; cd /build; \
    tarball=UERANSIM-${UERANSIM_VERSION}.tar.gz; \
    if [ -s "/cache/$tarball" ]; then cp "/cache/$tarball" "$tarball"; \
    else curl -fsSL -o "$tarball" "https://github.com/aligungr/UERANSIM/archive/refs/tags/v${UERANSIM_VERSION}.tar.gz"; fi; \
    echo "${UERANSIM_SHA256}  $tarball" | sha256sum -c -; \
    tar -xzf "$tarball"; cd "UERANSIM-${UERANSIM_VERSION}"; \
    make; \
    install -m 0755 build/nr-gnb build/nr-ue build/nr-cli build/nr-binder build/libdevbnd.so /out/bin/; \
    install -m 0644 config/open5gs-gnb.yaml config/open5gs-ue.yaml /out/config/; \
    install -m 0644 tools/rls-wireshark-dissector.lua /out/tools/

FROM ${NAMESPACE}/init13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"

ENV SRE_VERSION="sre/mobile13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"

ARG DEBIAN_FRONTEND="noninteractive"

ARG OPEN5GS_VERSION=2.8.0
ARG OPEN5GS_REPO=https://download.opensuse.org/repositories/home:/acetcom:/open5gs:/latest/Debian_13/
ARG OPEN5GS_SIGNER_FPR=7CE495387F8BC17D59767732FE7F42F276CEE0E6
ARG OPEN5GS_FUNCTIONS="common nrf scp amf smf upf ausf udm udr pcf nssf bsf"
ARG OPEN5GS_DBCTL_SHA256=7a4cc2df9c8fa882b81e27f5e8c41eee8bade11daaa85bf1803330b26ad3752e
ARG MONGODB_REPO=https://repo.mongodb.org/apt/debian/dists/trixie/mongodb-org/9.0/main/binary-amd64
ARG MONGODB_VERSION=9.0.9
ARG MONGODB_SHA256=1fb8581cb68ed22d94f4d4e245d235562dec386d20797888fc6bfe90f1d6ce78
ARG MONGOSH_VERSION=2.14.4
ARG MONGOSH_SHA256=64f0bcabf73ede5bd3d48406d74a692c48ef31f4a38bfb3937bc8c0a3796a848

# Open5GS (the cached .deb when all are there, else the OBS repository), MongoDB and mongosh (the cached .deb,
# else MongoDB's repository; checked), open5gs-dbctl (checked), and lksctp-tools (checksctp, sctp_test).  The apt
# lists and caches are removed in the same step (a later step would leave them in this layer).
RUN --mount=type=bind,source=cache,target=/cache \
    set -e; arch=$(dpkg --print-architecture); \
    if [ "$arch" != amd64 ]; then \
        echo "mobile13: amd64 only (no Open5GS nor MongoDB package for Debian 13 on $arch)" >&2; exit 1; \
    fi; \
    mkdir -p /tmp/mobile; cd /tmp/mobile; \
    fetch() { \
        if [ -s "/cache/$1" ]; then cp "/cache/$1" "$1"; else curl -fsSL -o "$1" "$2/$1"; fi; \
        echo "$3  $1" | sha256sum -c -; \
    }; \
    fetch mongodb-org-server_${MONGODB_VERSION}_amd64.deb "$MONGODB_REPO" "$MONGODB_SHA256"; \
    fetch mongodb-mongosh_${MONGOSH_VERSION}_amd64.deb "$MONGODB_REPO" "$MONGOSH_SHA256"; \
    fetch open5gs-dbctl "https://raw.githubusercontent.com/open5gs/open5gs/v${OPEN5GS_VERSION}/misc/db" \
        "$OPEN5GS_DBCTL_SHA256"; \
    cached=""; missing=""; \
    for function in $OPEN5GS_FUNCTIONS; do \
        deb=/cache/open5gs-${function}_${OPEN5GS_VERSION}_amd64.deb; \
        if [ -s "$deb" ]; then cached="$cached $deb"; else missing="$missing $function"; fi; \
    done; \
    apt-get update; \
    if [ -z "$missing" ]; then \
        apt-get install -y --no-install-recommends lksctp-tools $cached; \
    else \
        curl -fsSL "${OPEN5GS_REPO}Release.key" -o /tmp/open5gs.key; \
        mkdir -m 700 /tmp/gnupg; \
        gpg --homedir /tmp/gnupg --dry-run --quiet --no-keyring --import --import-options import-show \
            /tmp/open5gs.key | grep -q "${OPEN5GS_SIGNER_FPR}"; \
        gpg --homedir /tmp/gnupg --dearmor < /tmp/open5gs.key > /usr/share/keyrings/open5gs-archive-keyring.gpg; \
        rm -rf /tmp/gnupg /tmp/open5gs.key; \
        echo "deb [signed-by=/usr/share/keyrings/open5gs-archive-keyring.gpg] ${OPEN5GS_REPO} /" \
            > /etc/apt/sources.list.d/open5gs.list; \
        apt-get update; \
        packages=""; \
        for function in $OPEN5GS_FUNCTIONS; do packages="$packages open5gs-${function}=${OPEN5GS_VERSION}"; done; \
        apt-get install -y --no-install-recommends lksctp-tools $packages; \
        rm -f /etc/apt/sources.list.d/open5gs.list; \
    fi; \
    apt-get install -y --no-install-recommends ./mongodb-org-server_${MONGODB_VERSION}_amd64.deb \
        ./mongodb-mongosh_${MONGOSH_VERSION}_amd64.deb; \
    install -m 0755 open5gs-dbctl /usr/local/bin/open5gs-dbctl; \
    cd /; rm -rf /tmp/mobile; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/tmp/*

# UERANSIM: the programs, the sample configurations, the units, the dissector of the simulated radio link
COPY --from=ueransim /out/bin/ /usr/local/bin/
COPY --from=ueransim /out/config/ /usr/share/doc/ueransim/
COPY --from=ueransim /out/tools/rls-wireshark-dissector.lua /usr/share/doc/ueransim/
COPY ueransim-gnb.service ueransim-ue.service ueransim-ue@.service /lib/systemd/system/
RUN set -e; \
    chmod 0644 /lib/systemd/system/ueransim-gnb.service /lib/systemd/system/ueransim-ue.service \
        /lib/systemd/system/ueransim-ue@.service; \
    install -d -m 0755 /etc/ueransim; \
    install -m 0644 /usr/share/doc/ueransim/open5gs-gnb.yaml /etc/ueransim/gnb.yaml; \
    install -m 0644 /usr/share/doc/ueransim/open5gs-ue.yaml /etc/ueransim/ue.yaml; \
    plugins=$(tshark -G folders 2>/dev/null | awk -F'\t' '$1 ~ /^Global Lua Plugins:/ {print $2}'); \
    test -n "$plugins"; install -d -m 0755 "$plugins"; \
    install -m 0644 /usr/share/doc/ueransim/rls-wireshark-dissector.lua "$plugins/rls.lua"; \
    install -d -m 0755 /etc/iproute2; \
    test -e /etc/iproute2/rt_tables || install -m 0644 /usr/share/iproute2/rt_tables /etc/iproute2/rt_tables

# MongoDB: a small cache (the default is half of the memory the machine sees, the host's)
RUN set -e; conf=/etc/mongod.conf; \
    grep -q '^#  wiredTiger:$' "$conf"; \
    sed -i 's/^#  wiredTiger:$/  wiredTiger:\n    engineConfig:\n      cacheSizeGB: 0.25/' "$conf"; \
    grep -q '^      cacheSizeGB: 0.25$' "$conf"

# No service starts by itself (see the header), enable / disable still work on each; systemd-networkd off again
# and the sysctl file of the UPF's package removed (it is written only when the build host has IPv6 off);
# then the versions.
RUN set -e; \
    units="mongod ueransim-gnb ueransim-ue"; \
    for function in nrf scp amf smf upf ausf udm udr pcf nssf bsf; do units="$units open5gs-${function}d"; done; \
    for unit in $units; do \
        rm -f /etc/systemd/system/multi-user.target.wants/$unit.service; \
        systemctl enable $unit >/dev/null 2>&1 && systemctl disable $unit >/dev/null 2>&1 \
            || { echo "systemctl enable / disable $unit failed" >&2; exit 1; }; \
        test ! -e /etc/systemd/system/multi-user.target.wants/$unit.service; \
    done; \
    systemctl disable systemd-networkd >/dev/null 2>&1 || true; \
    test "$(systemctl is-enabled systemd-networkd 2>/dev/null)" = disabled; \
    rm -f /etc/sysctl.d/30-open5gs.conf; \
    test -f /etc/systemd/network/99-open5gs.netdev; test -f /etc/systemd/network/99-open5gs.network; \
    grep -q '^Name=ogstun$' /etc/systemd/network/99-open5gs.netdev; \
    printf '[NetDev]\nName=ogstun\nKind=tun\n\n[Tun]\nUser=open5gs\nGroup=open5gs\n' \
        > /etc/systemd/network/99-open5gs.netdev; \
    id open5gs >/dev/null; \
    for function in nrf scp amf smf upf ausf udm udr pcf nssf bsf; do \
        open5gs-${function}d -v | grep -q "v${OPEN5GS_VERSION}"; test -f /etc/open5gs/$function.yaml; \
    done; \
    mongod --version | grep -q "v${MONGODB_VERSION}"; \
    test "$(mongosh --version)" = "${MONGOSH_VERSION}"; \
    open5gs-dbctl help | grep -q "open5gs-dbctl:"; \
    nr-gnb --version 2>&1 | grep -q "${UERANSIM_VERSION}"; \
    nr-ue --version 2>&1 | grep -q "${UERANSIM_VERSION}"; \
    nr-cli --version 2>&1 | grep -q "${UERANSIM_VERSION}"

WORKDIR /

VOLUME /hosthome
VOLUME /shared
