ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval

#
# Storage image (the labs lvm.py, nfs.py, iscsi.py, quic.py, file-services.py, isp-access-uml.py... of lab/sre/_DRAFT_misc), on top
# of base13: a small Linux system ("the guest") that a lab machine runs with a kernel of its own, User Mode Linux, as an
# ordinary process.
#
# Why: LVM, device-mapper, md, the NFS server, the mounts of a file server's shares and PPP belong to the kernel, which
# all the machines of a host share: volume groups of the same name would meet, what a project leaves active would outlive
# it, the disks of the host would be in reach, and the rootless machines of the Podman engine have none of it.  A User
# Mode Linux kernel is a program: no KVM, no privileged machine, the same thing with every engine.
#
# What the image adds to base13, in /usr/local/lib/sre-guest:
#   - linux.uml: a kernel compiled here from Debian's sources (kernel/build.sh), configured as Debian's own package
#     user-mode-linux but for the lines of kernel/sre.config: the nftables of that package knows neither IPv4 nor IPv6.
#     Beside it, its configuration (config) and where its sources are (SOURCE);
#   - root.img: the system disk of the guest (ext4, read only for the machine: each guest writes in a copy-on-write
#     file of its own): Debian 13 with systemd, lvm2 and thin-provisioning-tools, mdadm, cryptsetup, the tools of ext4
#     and XFS, the NFS client and server with what goes with them (Kerberos client, autofs, tlshd, quotas), tcpdump,
#     sshd, nginx (that of nginx.org, as in base13: its quic_bpf loads an eBPF program, which a rootless machine may
#     not do), the clients of the file services (mount.cifs, which a rootless machine may not run either, smbclient,
#     lftp, tftp, curl) with the iPXE boot programs, by which a test client recognises what a boot server gives, pppd,
#     pppoe-server and the files of its RADIUS client (/dev/ppp is closed to a rootless machine), nftables, iptables and
#     iperf3, and the modules of that kernel this needs.
# Nothing starts by itself: lib/uml.py writes the program that starts a guest (lib/uml_guest.py) on the machine.
#
# amd64 only: Debian configures user-mode-linux for no other architecture we use.
#
#   _machine_specs = {
#        'disks1': {"image": sre_docker_image("storage13"), "shell": uml.GUEST_SHELL},
#       .....
#   }
#

# ----------------------------------------------------------------------------------------------------------------------
# the kernel and its modules, from Debian's sources (some minutes; the sources and the objects are gone at the end of the
# step).  kernel/sre.config = what differs from Debian's configuration, kernel/modules.required = what the labs need: the
# build stops when either is not in the result.
# ----------------------------------------------------------------------------------------------------------------------
FROM debian:13 AS kernel
ARG DEBIAN_FRONTEND="noninteractive"
COPY kernel/ /kernel/
RUN bash /kernel/build.sh

# ----------------------------------------------------------------------------------------------------------------------
# nginx of nginx.org (stable: HTTP/3 with OpenSSL 3.5), the package alone: the guest needs no curl nor gpg for it.  The
# signing key must have the fingerprint published on https://nginx.org/en/linux_packages.html.  A build host without
# access to nginx.org takes the package dropped in cache/ (see cache/README), as base13 does.
# ----------------------------------------------------------------------------------------------------------------------
FROM debian:13 AS nginx
ARG DEBIAN_FRONTEND="noninteractive"
COPY cache/ /cache/
RUN set -e; mkdir -p /out; \
    if ls /cache/nginx_*~trixie_amd64.deb >/dev/null 2>&1; then \
        cp "$(ls /cache/nginx_*~trixie_amd64.deb | sort -V | tail -1)" /out/; \
    else \
        apt-get update; apt-get install -y --no-install-recommends ca-certificates curl gpg; \
        curl -fsSL https://nginx.org/keys/nginx_signing.key -o /tmp/nginx_signing.key; \
        mkdir -m 700 /tmp/gnupg; \
        gpg --homedir /tmp/gnupg --dry-run --quiet --no-keyring --import --import-options import-show /tmp/nginx_signing.key \
            | grep -q 573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62; \
        gpg --homedir /tmp/gnupg --dearmor < /tmp/nginx_signing.key > /usr/share/keyrings/nginx-archive-keyring.gpg; \
        echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/debian trixie nginx" \
            > /etc/apt/sources.list.d/nginx.list; \
        printf 'Package: *\nPin: origin nginx.org\nPin: release o=nginx\nPin-Priority: 900\n' > /etc/apt/preferences.d/99nginx; \
        apt-get update; cd /out; apt-get download nginx; \
    fi; \
    ls -l /out

# ----------------------------------------------------------------------------------------------------------------------
# the system of the guest
# ----------------------------------------------------------------------------------------------------------------------
FROM debian:13 AS guest
ARG DEBIAN_FRONTEND="noninteractive"
COPY --from=nginx /out/ /tmp/nginx/
RUN set -e; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        systemd-sysv systemd-resolved- udev dbus kmod iproute2 iputils-ping openssh-server \
        lvm2 thin-provisioning-tools mdadm cryptsetup-bin systemd-cryptsetup \
        e2fsprogs xfsprogs parted fdisk \
        nfs-kernel-server nfs-common rpcbind krb5-user autofs ktls-utils openssl quota tcpdump \
        cifs-utils smbclient curl lftp tftp-hpa ipxe \
        ppp pppoe nftables iptables conntrack iperf3 traceroute python3 \
        procps psmisc less nano vim-tiny bash-completion man-db file rsync /tmp/nginx/nginx_*.deb; \
    test -x /sbin/mount.cifs; test -f /usr/lib/ipxe/undionly.kpxe; test -f /usr/lib/ipxe/ipxe.efi; \
    nginx -V 2>&1 | grep -q -- --with-http_v3_module; rm -f /etc/nginx/conf.d/default.conf; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old /var/log/*.log /var/log/apt
COPY --from=kernel /out/modules /usr/lib/modules
COPY guest/ /
# - the services of the network and of NFS wait for who needs them, the periodic jobs of a server are off;
# - no login on the consoles: a student comes in through sshd, on the link of the guest with its machine;
# - no foreign executables: that kernel has no binfmt_misc, and the two units would show as failed;
# - the NFS server does not start by itself (a lab about it starts it), nor the automounter, tlshd, the quotas, nginx,
#   nftables and iperf3;
# - pppoe-server -k gives pppd the path /etc/ppp/plugins/rp-pppoe.so, which no Debian package provides: a link to pppd's
#   own pppoe.so.  /etc/radiusclient (guest/etc/radiusclient, the files of identity13) is what its radius.so reads, and
#   servers holds the shared secrets: for root alone;
# - the boot waits for the network only in a lab that gives the guest one (uml.network_script()).
RUN set -e; \
    systemctl enable systemd-networkd ssh; \
    systemctl disable nfs-server rpcbind.service rpcbind.socket nfs-client.target autofs tlshd quota quotarpc nginx nftables iperf3 \
        systemd-networkd-wait-online.service mdmonitor-oneshot.timer \
        mdcheck_start.timer mdcheck_continue.timer apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer \
        fstrim.timer e2scrub_all.timer e2scrub_reap.service man-db.timer 2>/dev/null || true; \
    systemctl mask getty@tty1.service serial-getty@.service systemd-binfmt.service \
        proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount; \
    systemctl set-default multi-user.target; \
    passwd -l root; rm -f /etc/motd /etc/update-motd.d/*; \
    printf 'LANG=C.UTF-8\n' > /etc/default/locale; \
    mkdir -p /etc/ppp/plugins; ln -s "$(ls /usr/lib/pppd/*/pppoe.so | head -n 1)" /etc/ppp/plugins/rp-pppoe.so; \
    test -f /etc/ppp/plugins/rp-pppoe.so; test -n "$(ls /usr/lib/pppd/*/radius.so)"; test -x /usr/sbin/pppoe-server; \
    chmod 600 /etc/radiusclient/servers; \
    chmod 600 /etc/ssh/ssh_host_*_key; mandb -q || true
# the tools that measure a host (lab host-performance.py): iostat, pidstat, mpstat, sar and iotop.  No record is taken until
# a student turns the collection on: neither the timers nor the cron jobs of sysstat.  Not iotop-c: it shows 0 for every process
# here (this kernel puts a padding attribute before the figures of a process, which that program does not skip)
RUN set -e; \
    apt-get update; apt-get install -y --no-install-recommends sysstat iotop; \
    systemctl disable sysstat.service sysstat-collect.timer sysstat-rotate.timer sysstat-summary.timer; \
    test -x /usr/bin/sar; test -x /usr/bin/pidstat; test -x /usr/libexec/sysstat/sadc; test -x /usr/sbin/iotop; \
    rm -f /var/log/sysstat/*; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old /var/log/*.log /var/log/apt
# What a host watches itself with (lab host-security.py): auditd and its plugins, AppArmor and its tools, AIDE, Lynis, sudo.
# Nothing of it starts by itself, and AppArmor needs a kernel started with security=apparmor (uml.start_guest(kernel=...)):
# the other labs see no difference.
RUN set -e; \
    apt-get update; \
    apt-get install -y --no-install-recommends auditd audispd-plugins apparmor apparmor-utils aide lynis sudo; \
    systemctl disable auditd audit-rules apparmor lynis.timer 2>/dev/null || true; \
    test -x /usr/sbin/audisp-remote; test -x /usr/sbin/aa-logprof; test -x /usr/bin/aide; test -x /usr/sbin/lynis; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old /var/log/*.log /var/log/apt; mandb -q || true
# Disks over the network (lab iscsi.py): targetcli and the unit that gives a target its configuration back at a boot, the
# initiator, multipath, the tools of SCSI (sg_persist, lsscsi).  Nothing of it starts by itself, so that the other labs see no
# difference, and each guest makes its own initiator name at the first start of iscsid (GenerateName: a name written here would
# be that of every guest, and a target ends the session of the first when the second comes in)
RUN set -e; \
    apt-get update; \
    apt-get install -y --no-install-recommends targetcli-fb open-iscsi multipath-tools sg3-utils lsscsi; \
    systemctl disable multipathd.service iscsid.service iscsid.socket open-iscsi.service rtslib-fb-targetctl.service; \
    echo 'GenerateName=yes' > /etc/iscsi/initiatorname.iscsi; chmod 600 /etc/iscsi/initiatorname.iscsi; \
    grep -q GenerateName /usr/lib/open-iscsi/startup-checks.sh; \
    test -x /usr/bin/targetcli; test -x /usr/sbin/iscsiadm; test -x /usr/sbin/multipath; test -x /usr/bin/sg_persist; \
    for unit in multipathd.service iscsid.service iscsid.socket open-iscsi.service rtslib-fb-targetctl.service; do \
        [ "$(systemctl is-enabled $unit)" = disabled ]; done; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old /var/log/*.log /var/log/apt; mandb -q || true

# ----------------------------------------------------------------------------------------------------------------------
# its disk: the smallest file that leaves the guest some room (a file of a Docker layer keeps no hole).  No machine id, that of
# D-Bus included, which systemd would take at the first boot: every guest would have the same, and the same address on its bridges.
# ----------------------------------------------------------------------------------------------------------------------
FROM guest AS disk
ARG VERSION
ARG GUEST_FREE_MB=160
COPY --from=guest / /tree
RUN set -e; cd /tree; \
    rm -rf .dockerenv dev proc sys run tmp; mkdir -p dev proc sys run; mkdir -m 1777 tmp; \
    echo guest > etc/hostname; printf '127.0.0.1 localhost\n127.0.1.1 guest\n' > etc/hosts; \
    rm -f etc/resolv.conf; : > etc/resolv.conf; : > etc/machine-id; rm -f var/lib/dbus/machine-id; echo "sre/storage13:${VERSION} (guest)" > etc/sre_version; \
    size=$(du -sm --apparent-size . | cut -f1); used=$(du -sm . | cut -f1); [ "$used" -gt "$size" ] && size=$used; \
    mke2fs -q -t ext4 -L root -m 0 -J size=8 -N 40000 -d /tree /root.img "$((size + size / 20 + GUEST_FREE_MB))M"; \
    e2fsck -fn /root.img; chmod 644 /root.img; ls -l /root.img; dumpe2fs -h /root.img 2>/dev/null | grep -E 'Block count|Free blocks'

# ----------------------------------------------------------------------------------------------------------------------
# the image of the machines
# ----------------------------------------------------------------------------------------------------------------------
FROM ${NAMESPACE}/base13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"
ENV SRE_VERSION="sre/storage13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"
COPY --from=kernel /out/kernel/ /usr/local/lib/sre-guest/
COPY --from=disk /root.img /usr/local/lib/sre-guest/root.img
# host-security.py: the audit of the system calls and AppArmor are in the kernel itself, no module says so
RUN grep -qx CONFIG_AUDITSYSCALL=y /usr/local/lib/sre-guest/config && grep -qx CONFIG_SECURITY_APPARMOR=y /usr/local/lib/sre-guest/config
