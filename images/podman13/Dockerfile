ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval

#
# Podman image (the labs podman1.py, podman2.py and podman3.py of lab/sre/_DRAFT_misc), on top of base13: a Podman host with
# a kernel of its own.  As in storage13, a lab machine runs a small Debian 13 ("the guest") under a User Mode Linux kernel, an
# ordinary process.
#
# Why: a rootless user of Podman needs 65536 subordinate ids above 100000, and the machines of the Podman engine have 65536
# ids in all; the containers of root need the mounts, the bridges and the nftables of a real root.  In the guest, root is the
# root of its kernel and every id is there: no privileged machine, the same thing with every engine.
#
# What the image adds to base13, in /usr/local/lib/sre-guest: linux.uml, config, SOURCE and root.img, as in storage13, whose
# recipe of the kernel and files of the guest are used here (the build context "storage13").  In root.img:
#   - Debian 13's podman 5.4, skopeo, podman-compose, crun, conmon, netavark + aardvark-dns, passt (the rootless network),
#     uidmap, and Docker's client with Compose (docker-cli, docker-compose: they talk to the API of Podman, no daemon);
#   - the Docker Hub images of the labs as tarballs (/usr/local/share/sre-docker-images, those of devops13: the build context
#     "devops13", filled by `make docker-hub-images`), loaded by sre-podman-load into the store of whoever runs it.
# Nothing starts by itself: lib/podman_helpers.py (start_podman_host) and lib/uml.py start a guest.
#
# The build contexts are given by images/Makefile (make podman13); by hand, in images/:
#   docker build --build-context storage13=storage13 --build-context devops13=devops13 ... podman13
#
# amd64 only, as storage13.
#
#   _machine_specs = {
#        'host1': {**podman_helpers.PODMAN_HOST, "color": "lightblue"},
#       .....
#   }
#

# ----------------------------------------------------------------------------------------------------------------------
# the kernel and its modules (some minutes): the recipe of storage13, with the modules of kernel/ besides
# ----------------------------------------------------------------------------------------------------------------------
FROM debian:13 AS kernel
ARG DEBIAN_FRONTEND="noninteractive"
COPY --from=storage13 kernel/ /kernel/
COPY kernel/ /kernel/podman13/
RUN bash /kernel/build.sh /kernel/podman13

# ----------------------------------------------------------------------------------------------------------------------
# the system of the guest
# ----------------------------------------------------------------------------------------------------------------------
FROM debian:13 AS guest
ARG DEBIAN_FRONTEND="noninteractive"
# Not buildah's command line (129 MB): `podman build` has it.  The packages enable netavark's DHCP proxy, its reload by
# firewalld (which is not there) and machines.target: removed.
RUN set -e; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        systemd-sysv systemd-resolved- udev dbus kmod iproute2 iputils-ping openssh-server e2fsprogs nftables conntrack \
        tcpdump curl jq openssl ca-certificates python3 \
        podman skopeo podman-compose crun conmon netavark aardvark-dns passt uidmap catatonit containers-storage \
        golang-github-containers-common systemd-container dbus-user-session libpam-systemd \
        docker-cli docker-compose \
        procps psmisc less nano vim-tiny bash-completion man-db file; \
    rm -f /etc/systemd/system/default.target.wants/netavark-dhcp-proxy.service \
        /etc/systemd/system/sockets.target.wants/netavark-dhcp-proxy.socket \
        /etc/systemd/system/firewalld.service.wants/netavark-firewalld-reload.service \
        /etc/systemd/system/multi-user.target.wants/machines.target; \
    podman --version; skopeo --version; podman-compose --version >/dev/null; docker compose version; \
    test -u /usr/bin/newuidmap; test -u /usr/bin/newgidmap; ! test -e /usr/bin/dockerd; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old /var/log/*.log /var/log/apt
COPY --from=kernel /out/modules /usr/lib/modules
COPY --from=storage13 guest/etc/fstab /etc/fstab
COPY --from=storage13 guest/etc/profile.d/ /etc/profile.d/
COPY --from=storage13 guest/etc/ssh/ /etc/ssh/
COPY --from=storage13 guest/etc/systemd/ /etc/systemd/
COPY guest/ /
COPY --from=devops13 cache/*.tar /usr/local/share/sre-docker-images/
COPY --from=devops13 --chmod=0755 sre-podman-load /usr/local/bin/sre-podman-load
# - no login on the consoles, no foreign executables, no periodic job, the wait for the network at boot: as in storage13;
# - no podman unit is enabled (podman.socket, podman-restart.service and podman-auto-update.timer are the students' work);
# - the ssh link by which the machine enters its guest opens no session of logind: from inside one, su - and runuser -l open
#   none of their own, and the user has neither XDG_RUNTIME_DIR nor its systemd (measured: `systemctl --user` fails).
RUN set -e; \
    sed -i 's|^@include common-session$|session optional pam_umask.so\nsession required pam_unix.so|' /etc/pam.d/sshd; \
    grep -qx 'session required pam_unix.so' /etc/pam.d/sshd; ! grep -q '^@include common-session$' /etc/pam.d/sshd; \
    systemctl enable systemd-networkd ssh; \
    systemctl disable nftables systemd-networkd-wait-online.service apt-daily.timer apt-daily-upgrade.timer \
        dpkg-db-backup.timer fstrim.timer e2scrub_all.timer e2scrub_reap.service man-db.timer \
        podman.socket podman.service podman-restart.service podman-auto-update.timer podman-auto-update.service \
        podman-clean-transient.service 2>/dev/null || true; \
    systemctl --global disable podman.socket podman.service podman-restart.service podman-auto-update.timer \
        podman-auto-update.service 2>/dev/null || true; \
    ! find /etc/systemd -name 'podman*' -o -name 'netavark*' | grep -q .; \
    systemctl mask getty@tty1.service serial-getty@.service systemd-binfmt.service \
        proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount; \
    systemctl set-default multi-user.target; \
    passwd -l root; rm -f /etc/motd /etc/update-motd.d/*; \
    printf 'LANG=C.UTF-8\n' > /etc/default/locale; \
    chmod 755 /usr/local/share/sre-docker-images; chmod 644 /usr/local/share/sre-docker-images/*.tar; \
    for name in alpine busybox nginx python redis registry; do \
        ls /usr/local/share/sre-docker-images/${name}_*.tar; done; \
    chmod 600 /etc/ssh/ssh_host_*_key; mandb -q || true

# ----------------------------------------------------------------------------------------------------------------------
# its disk: the smallest file that leaves the guest some room (a file of a Docker layer keeps no hole).  The stores of Podman
# and the home directories are on disks of the lab: podman_helpers.start_podman_host().  No machine id, that of D-Bus included,
# which systemd would take at the first boot: every guest would have the same, and the same hardware address on its bridges.
# ----------------------------------------------------------------------------------------------------------------------
FROM guest AS disk
ARG VERSION
ARG GUEST_FREE_MB=300
COPY --from=guest / /tree
RUN set -e; cd /tree; \
    rm -rf .dockerenv dev proc sys run tmp; mkdir -p dev proc sys run; mkdir -m 1777 tmp; \
    echo guest > etc/hostname; printf '127.0.0.1 localhost\n127.0.1.1 guest\n' > etc/hosts; \
    rm -f etc/resolv.conf; : > etc/resolv.conf; : > etc/machine-id; rm -f var/lib/dbus/machine-id; echo "sre/podman13:${VERSION} (guest)" > etc/sre_version; \
    size=$(du -sm --apparent-size . | cut -f1); used=$(du -sm . | cut -f1); [ "$used" -gt "$size" ] && size=$used; \
    mke2fs -q -t ext4 -L root -m 0 -J size=8 -N 60000 -d /tree /root.img "$((size + size / 20 + GUEST_FREE_MB))M"; \
    e2fsck -fn /root.img; chmod 644 /root.img; ls -l /root.img; dumpe2fs -h /root.img 2>/dev/null | grep -E 'Block count|Free blocks'

# ----------------------------------------------------------------------------------------------------------------------
# the image of the machines
# ----------------------------------------------------------------------------------------------------------------------
FROM ${NAMESPACE}/base13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"
ENV SRE_VERSION="sre/podman13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"
COPY --from=kernel /out/kernel/ /usr/local/lib/sre-guest/
COPY --from=disk /root.img /usr/local/lib/sre-guest/root.img
