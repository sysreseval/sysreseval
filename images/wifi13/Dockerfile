# syntax=docker/dockerfile:1
ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval

#
# Wi-Fi image (the lab wifi.py of lab/sre/_DRAFT_misc), on top of base13: as storage13, a small Linux system ("the guest")
# that a lab machine runs with a kernel of its own, User Mode Linux, as an ordinary process.
#
# Why: the radios are simulated by a module of the kernel (mac80211_hwsim).  In the kernel of the host they would be shared
# by every project, and a rootless machine could not have one.
#
# What differs from storage13, whose files are read through the build context "storage13" (images/Makefile):
#   - linux.uml has the Wi-Fi stack, the simulated radios, bridges and VLANs (kernel/);
#   - root.img has hostapd, wpa_supplicant, eapol_test, iw and the database of the radio regulations, and neither the
#     storage nor the file server tools.
# The radio networks between the machines are the work of lib/wifi_air.py, which a lab writes in the guests.
#
# amd64 only: Debian configures user-mode-linux for no other architecture we use.
#

FROM debian:13 AS kernel
ARG DEBIAN_FRONTEND="noninteractive"
COPY --from=storage13 kernel/ /kernel/
COPY kernel/ /kernel-wifi/
RUN bash /kernel/build.sh /kernel-wifi

FROM debian:13 AS guest
ARG DEBIAN_FRONTEND="noninteractive"
RUN set -e; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        systemd-sysv systemd-resolved- udev dbus kmod iproute2 iputils-ping iputils-arping openssh-server \
        hostapd wpasupplicant eapoltest iw wireless-regdb rfkill \
        openssl curl tcpdump nftables e2fsprogs python3 \
        procps psmisc less nano vim-tiny bash-completion man-db file; \
    test -f /lib/firmware/regulatory.db; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old /var/log/*.log /var/log/apt
COPY --from=kernel /out/modules /usr/lib/modules
COPY --from=storage13 guest/ /
# as in storage13: no login on the consoles, no foreign executables, no periodic job.  hostapd and wpa_supplicant do not
# start by themselves: the units hostapd@<interface> and wpa_supplicant@<interface> are for the students.
RUN set -e; \
    rm -rf /etc/radiusclient; \
    systemctl enable systemd-networkd ssh; \
    systemctl disable hostapd wpa_supplicant nftables systemd-networkd-wait-online.service \
        apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer fstrim.timer e2scrub_all.timer e2scrub_reap.service \
        man-db.timer 2>/dev/null || true; \
    systemctl unmask hostapd 2>/dev/null || true; \
    systemctl mask getty@tty1.service serial-getty@.service systemd-binfmt.service \
        proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount; \
    systemctl set-default multi-user.target; \
    passwd -l root; rm -f /etc/motd /etc/update-motd.d/*; \
    printf 'LANG=C.UTF-8\n' > /etc/default/locale; \
    printf 'options mac80211_hwsim radios=0 channels=1\n' > /etc/modprobe.d/sre-radios.conf; \
    chmod 600 /etc/ssh/ssh_host_*_key; mandb -q || true

FROM guest AS disk
ARG VERSION
ARG GUEST_FREE_MB=100
COPY --from=guest / /tree
# var/lib/dbus/machine-id: systemd takes it when etc/machine-id is empty; the bridges of all the guests would have the same address
RUN set -e; cd /tree; \
    rm -rf .dockerenv dev proc sys run tmp; mkdir -p dev proc sys run; mkdir -m 1777 tmp; \
    echo guest > etc/hostname; printf '127.0.0.1 localhost\n127.0.1.1 guest\n' > etc/hosts; \
    rm -f etc/resolv.conf; : > etc/resolv.conf; : > etc/machine-id; rm -f var/lib/dbus/machine-id; echo "sre/wifi13:${VERSION} (guest)" > etc/sre_version; \
    size=$(du -sm --apparent-size . | cut -f1); used=$(du -sm . | cut -f1); [ "$used" -gt "$size" ] && size=$used; \
    mke2fs -q -t ext4 -L root -m 0 -J size=8 -N 40000 -d /tree /root.img "$((size + size / 20 + GUEST_FREE_MB))M"; \
    e2fsck -fn /root.img; chmod 644 /root.img; ls -l /root.img; dumpe2fs -h /root.img 2>/dev/null | grep -E 'Block count|Free blocks'

FROM ${NAMESPACE}/base13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"
ENV SRE_VERSION="sre/wifi13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"
COPY --from=kernel /out/kernel/ /usr/local/lib/sre-guest/
COPY --from=disk /root.img /usr/local/lib/sre-guest/root.img
