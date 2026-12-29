ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval

#
# Active Directory image (the lab samba-ad.py of lab/sre/_DRAFT_misc), on top of init13: a domain controller, and what a Linux
# machine needs to become a member of the domain (the packages: domain.sh), twice:
#
#   - on the machine itself, for the clients of the lab and its web server (libapache2-mod-auth-gssapi: a web page opened with a
#     ticket), which are ordinary machines;
#   - in a small Debian 13 ("the guest") that a machine runs with a kernel of its own, User Mode Linux, as storage13 does: a
#     controller writes the security.NTACL attributes of its sysvol, and the accounts of a domain have numbers far above 65536
#     (3000000 and more on a controller, those of sssd on a workstation).  The root of a rootless machine may not do the first
#     and has no such number; the root of a guest is the root of its kernel, the same with every engine.
#
# In /usr/local/lib/sre-guest: linux.uml, config, SOURCE and root.img, as in storage13, whose recipe of the kernel and files of
# the guest are used here (the build context "storage13", given by images/Makefile; by hand, in images/:
#   docker build --build-context storage13=storage13 ... ad13).
# Nothing starts by itself: the lab starts the guests (lib/uml.py) and the services.
#
# amd64 only, as storage13.
#
#   _machine_specs = {
#        'dc1': {"image": sre_docker_image("ad13"), "shell": uml.GUEST_SHELL},          # with uml.start_guest() in initial()
#        'web7': {"image": sre_docker_image("ad13"), "privileged": True, "entrypoint": "/sbin/init"},
#       .....
#   }
#

# ----------------------------------------------------------------------------------------------------------------------
# the kernel and its modules (some minutes): the recipe of storage13 as it is
# ----------------------------------------------------------------------------------------------------------------------
FROM debian:13 AS kernel
ARG DEBIAN_FRONTEND="noninteractive"
COPY --from=storage13 kernel/ /kernel/
RUN bash /kernel/build.sh

# ----------------------------------------------------------------------------------------------------------------------
# the system of the guest: the packages of the domain, and the tools base13 gives the ordinary machines
# ----------------------------------------------------------------------------------------------------------------------
FROM debian:13 AS guest
ARG DEBIAN_FRONTEND="noninteractive"
RUN --mount=type=bind,source=domain.sh,target=/domain.sh SRE_IMAGE_BUILD=1 bash /domain.sh \
        systemd-sysv systemd-resolved- udev dbus polkitd kmod iproute2 iputils-ping openssh-server e2fsprogs \
        tcpdump curl bind9-dnsutils ca-certificates openssl python3 sudo rsync cron \
        procps psmisc less nano vim-tiny bash-completion man-db file \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old /var/log/*.log /var/log/apt
COPY --from=kernel /out/modules /usr/lib/modules
COPY --from=storage13 guest/etc/fstab /etc/fstab
COPY --from=storage13 guest/etc/profile.d/ /etc/profile.d/
COPY --from=storage13 guest/etc/ssh/ /etc/ssh/
COPY --from=storage13 guest/etc/systemd/ /etc/systemd/
# - the accounts student and etudiant of base13: the evaluation opens its sessions from an ordinary account;
# - no login on the consoles, no foreign executables, no periodic job, the wait for the network at boot: as in storage13.
RUN set -e; \
    useradd -m -s /bin/bash student; echo student:student | chpasswd; useradd -m -s /bin/bash etudiant; \
    systemctl enable systemd-networkd ssh; \
    systemctl disable systemd-networkd-wait-online.service apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer \
        fstrim.timer e2scrub_all.timer e2scrub_reap.service man-db.timer 2>/dev/null || true; \
    systemctl mask getty@tty1.service serial-getty@.service systemd-binfmt.service \
        proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount; \
    systemctl set-default multi-user.target; \
    passwd -l root; rm -f /etc/motd /etc/update-motd.d/*; \
    printf 'LANG=C.UTF-8\n' > /etc/default/locale; \
    chmod 600 /etc/ssh/ssh_host_*_key; mandb -q || true

# ----------------------------------------------------------------------------------------------------------------------
# its disk: the smallest file that leaves the guest some room (a file of a Docker layer keeps no hole).  No machine id, that of
# D-Bus included, which systemd would take at the first boot: every guest would have the same.
# ----------------------------------------------------------------------------------------------------------------------
FROM guest AS disk
ARG VERSION
ARG GUEST_FREE_MB=400
COPY --from=guest / /tree
RUN set -e; cd /tree; \
    rm -rf .dockerenv dev proc sys run tmp; mkdir -p dev proc sys run; mkdir -m 1777 tmp; \
    echo guest > etc/hostname; printf '127.0.0.1 localhost\n127.0.1.1 guest\n' > etc/hosts; \
    rm -f etc/resolv.conf; : > etc/resolv.conf; : > etc/machine-id; rm -f var/lib/dbus/machine-id; echo "sre/ad13:${VERSION} (guest)" > etc/sre_version; \
    size=$(du -sm --apparent-size . | cut -f1); used=$(du -sm . | cut -f1); [ "$used" -gt "$size" ] && size=$used; \
    mke2fs -q -t ext4 -L root -m 0 -J size=8 -N 60000 -d /tree /root.img "$((size + size / 20 + GUEST_FREE_MB))M"; \
    e2fsck -fn /root.img; chmod 644 /root.img; ls -l /root.img; dumpe2fs -h /root.img 2>/dev/null | grep -E 'Block count|Free blocks'

# ----------------------------------------------------------------------------------------------------------------------
# the image of the machines
# ----------------------------------------------------------------------------------------------------------------------
FROM ${NAMESPACE}/init13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"
ARG DEBIAN_FRONTEND="noninteractive"
# mod_auth_gssapi is enabled at installation: the students enable it.
RUN --mount=type=bind,source=domain.sh,target=/domain.sh SRE_IMAGE_BUILD=1 bash /domain.sh libapache2-mod-auth-gssapi \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && a2dismod -f auth_gssapi
COPY --from=kernel /out/kernel/ /usr/local/lib/sre-guest/
COPY --from=disk /root.img /usr/local/lib/sre-guest/root.img
# what a sysvol asks of the file system of a guest: ext4 is in the kernel itself, no module says so
RUN grep -qx CONFIG_EXT4_FS_SECURITY=y /usr/local/lib/sre-guest/config && grep -qx CONFIG_EXT4_FS_POSIX_ACL=y /usr/local/lib/sre-guest/config
ENV SRE_VERSION="sre/ad13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"
