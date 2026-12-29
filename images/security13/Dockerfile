# yersinia (the classic layer-2 attack tool: STP / VLAN / DTP / DHCP) is NOT in Debian 13
# (trixie); it is in bookworm (0.8.2-2.1) and testing/unstable (0.8.2-2.4).  This build stage
# builds 0.8.2 from upstream (github.com/tomac/yersinia), or takes the prebuilt binary /
# source tarball dropped in security13/cache/ on a build host without GitHub.  It is
# **best-effort**: if the build fails the binary is simply absent, and the lab's layer-2
# attacks use scapy instead (the grader never needs yersinia — it is for the student to see
# the attack with the real tool).  The final image never fails for want of it.
ARG VERSION=latest
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval

FROM debian:13 AS yersinia
ARG DEBIAN_FRONTEND="noninteractive"
COPY cache/ /cache/
RUN set -e; mkdir -p /out; \
    if [ -x /cache/yersinia ]; then cp /cache/yersinia /out/yersinia; \
    else \
        apt-get update && apt-get install -y --no-install-recommends \
            ca-certificates git autoconf automake libtool pkg-config gcc make \
            libnet1-dev libpcap-dev libgtk-3-dev libnl-3-dev libnl-genl-3-dev libncurses-dev; \
        if ls /cache/yersinia-*.tar.gz >/dev/null 2>&1; then \
            tar -xzf "$(ls /cache/yersinia-*.tar.gz | sort -V | tail -1)" -C /tmp; \
            mv /tmp/yersinia-* /tmp/yersinia; \
        else \
            git clone --depth 1 https://github.com/tomac/yersinia.git /tmp/yersinia; \
        fi; \
        cd /tmp/yersinia; \
        ( ./autogen.sh || { aclocal && autoconf && automake --add-missing; } ) >/tmp/y.log 2>&1 || true; \
        ( ./configure --without-gtk && make -j"$(nproc)" ) >>/tmp/y.log 2>&1 \
            && cp src/yersinia /out/yersinia \
            || { echo "yersinia build failed (best-effort, skipped); tail of log:"; tail -20 /tmp/y.log; }; \
    fi; \
    ls -l /out || true

# --- the image -------------------------------------------------------------------------------
FROM ${NAMESPACE}/base13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"

#
# Security image for the layer-2 / IPv6 LAN attack labs (lab/sre/_DRAFT_misc/lan-attacks2.py and
# lan-attacks3.py).  base13 already has the defence and diagnostic tools (nftables, bridge-utils,
# the latest iproute2 with `bridge link set ... fdb_max_learned / root_block / guard`, radvd,
# ndisc6, arping, arptables, isc-dhcp-server, scapy, tcpdump/tshark, hping3, ettercap).  This
# image adds the *offensive* command-line tools, so that these do NOT ship in the universal base13
# that every unrelated lab uses.  About 5 MB of Debian 13 packages on top of base13:
#
#   - dsniff (macof: a MAC-table flood; arpspoof) ;
#   - thc-ipv6 (fake_router6, parasite6, flood_router26, fake_dhcps6: the IPv6 attack toolkit) ;
#   - dhcpig (a DHCP-exhaustion scapy script) ;
#   - macchanger (change an interface's MAC address) ;
#   - sslsplit (transparent TLS interception, the part-7 man-in-the-middle of lan-attacks2) ;
#   - yersinia (STP / VLAN / DTP, best-effort from source: see the build stage above).
#
# scapy (in base13) crafts every frame the labs need; the real tools above let the student see the
# attack under its usual name.  The GRADER never runs them: it uses the scapy probes of
# lib/switch_probe.py and lib/ipv6_probe.py.  No daemon of these packages autostarts (base13 has no
# systemd; a machine that needs a genuine one names init13 explicitly — none of these labs does).
#
ENV SRE_VERSION="sre/security13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"

ARG DEBIAN_FRONTEND="noninteractive"
# (the apt lists and caches are removed in the same step: a later step would leave them in this layer)
RUN apt-get update && apt-get install -y --no-install-recommends \
    dsniff \
    thc-ipv6 \
    dhcpig \
    macchanger \
    sslsplit \
    libnet1 \
    libnl-3-200 \
    libnl-genl-3-200 \
 && apt-get clean \
 && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*

# yersinia from the build stage (absent if its build failed: best-effort, see above)
COPY --from=yersinia /out/ /usr/local/sbin/
RUN if [ -x /usr/local/sbin/yersinia ]; then yersinia --help >/dev/null 2>&1 && echo "yersinia ok" || echo "yersinia present but not runnable"; \
    else echo "yersinia absent (best-effort); the layer-2 attacks use scapy"; fi

# macchanger asks a debconf question at install (whether to change MACs on ifup): it is answered
# "false" by the noninteractive frontend; nothing is enabled.
WORKDIR /

VOLUME /hosthome
VOLUME /shared
