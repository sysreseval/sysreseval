SHELL := /bin/bash

VERSION   ?= 1.55
NAMESPACE ?= sysreseval

# An image may have its own version: one line `VERSION_<image> := <version>` here (none by default).
# It is then tagged, built and pushed under that version, the others under VERSION, and an image
# built FROM it takes it at that version.  `make images` of the top-level Makefile copies VERSION and
# these lines into src/SRE/params.py (default_docker_image_version, docker_image_versions).
# Meant for the images nothing is built from: the tag of an image says nothing of its parent, so
# - a new version of base13 / init13 / base12 alone changes the images built from it under their
#   unchanged tag (give them a new version too, or raise VERSION);
# - when VERSION is raised, remove these lines (or raise them): an image that keeps its own version
#   is built again on the new version of its parent, under its old tag.
# VERSION_identity13 := 1.35
# 1.55: ptunnel-ng in base13 for the ICMP tunnelling lab (lab/sre/_DRAFT_misc/icmp-tunnel.py); every image
# built on base13 takes this version with it.  The Debian 12 images are not concerned and stay at 1.38:
VERSION_base12 := 1.38
VERSION_init12 := 1.38
VERSION_mongo13 := 1.56
VERSION_storage13 := 1.65
VERSION_wifi13 := 1.64
VERSION_podman13 := 1.63
VERSION_netdev13 := 1.66
VERSION_security13 := 1.66
VERSION_ad13 := 1.67
VERSION_cdev13 := 1.68
# What the versions before 1.55 brought to one image alone:
# web13 1.39: mariadb-backup for the MariaDB lab; 1.40: the .deb pool of the S103 server project;
# 1.41: ModSecurity + OWASP CRS + sqlmap for the web application security lab
# 1.51: LemonLDAP::NG, mod_auth_openidc and mod_auth_mellon for the single sign-on lab
# 1.53: PostgreSQL 17, PgBouncer, Patroni and etcd for the PostgreSQL lab
# 1.54: Pacemaker, Corosync, pcs and the fencing agent for the cluster lab
# (nothing is built FROM web13)
# devops13 1.42: Forgejo, forgejo-runner, the CI job image and actions/checkout for the CI/CD lab
# (lab/sre/_DRAFT_misc/cicd.py); 1.44: Podman, skopeo and podman-compose for the Podman labs
# (podman1.py, podman2.py, podman3.py, which run on podman13 since 1.63); 1.45: OpenTofu with its Docker
# provider and OpenBao for the labs opentofu.py and openbao.py; nothing is built FROM devops13
# monitoring13 1.52: RabbitMQ 4.0 (Erlang 27), python3-pika and amqp-tools for the RabbitMQ lab
# (lab/sre/_DRAFT_misc/rabbitmq.py); observability13 is built FROM it and takes a new version with it
# observability13 1.43: Grafana, Loki, Alloy, otelcol and Jaeger for the observability lab
# (lab/sre/_DRAFT_misc/observability.py), FROM monitoring13; 1.52: the same on monitoring13 1.52;
# nothing is built FROM observability13
# identity13 1.46: Samba as a file server, smbclient, cifs-utils, vsftpd, lftp, tftpd-hpa, tftp-hpa
# and the iPXE boot files for the file services lab (lab/sre/_DRAFT_misc/file-services.py), and the
# /etc/rc*.d links of its mail and AAA units kept (2026-12-23); 1.47: ppp, pppoe (pppoe-server),
# kea-dhcp6-server, wide-dhcpv6-client and /etc/radiusclient for the ISP access lab
# (lab/sre/_DRAFT_misc/isp-access.py); nothing is built FROM identity13
# netdev13 1.48: tayga and clatd for the IPv6 transition lab (lab/sre/_DRAFT_misc/ipv6-transition.py);
# 1.66: Netmiko, Jinja2 and PyYAML for the network automation lab (lab/sre/_DRAFT_misc/network-automation.py);
# nothing is built FROM netdev13
# mobile13 1.49: a new image, Open5GS (the 5G core functions), MongoDB and UERANSIM for the 5G core lab
# (lab/sre/_DRAFT_misc/5g-core.py), FROM init13; amd64 only; nothing is built FROM mobile13
# ad13 1.50: a new image, Samba as an Active Directory domain controller, winbind, sssd, realmd and
# mod_auth_gssapi for the Active Directory lab (lab/sre/_DRAFT_misc/samba-ad.py), FROM init13; nothing is
# built FROM ad13
# 1.67: the same packages also in a small Debian 13 under a User Mode Linux kernel (the recipe of storage13), so that the lab
# runs with every engine; amd64 only since then
# mongo13 1.56: a new image, MongoDB (mongod, mongos, mongosh, the database tools) and python3-pymongo for the
# MongoDB lab (lab/sre/_DRAFT_misc/mongodb.py), FROM init13; amd64 only; nothing is built FROM mongo13
# storage13 1.57: a new image, a small Debian 13 under a User Mode Linux kernel, with the LVM, RAID, encryption and
# NFS tools, for the LVM lab (lab/sre/_DRAFT_misc/lvm.py), FROM base13; amd64 only; nothing is built FROM storage13
# storage13 1.58: Kerberos client, autofs, tlshd, quotas and tcpdump in the guest, which may have network interfaces, for
# the NFS lab (lab/sre/_DRAFT_misc/nfs.py)
# storage13 1.59: nginx of nginx.org in the guest, for the QUIC lab (lab/sre/_DRAFT_misc/quic.py: quic_bpf)
# storage13 1.60: cifs-utils, smbclient, curl, lftp, tftp-hpa and ipxe in the guest, for the file services lab
# (lab/sre/_DRAFT_misc/file-services.py: mount.cifs)
# storage13 1.61: a kernel of our own (Debian's sources and configuration, with nftables for IPv4 and IPv6), ppp, pppoe, nftables,
# iptables and iperf3 in the guest, for the ISP access lab (lab/sre/_DRAFT_misc/isp-access.py)
# storage13 1.62: sysstat and iotop in the guest, /proc/pressure, the modules dm-delay and zram, for the host performance lab
# (lab/sre/_DRAFT_misc/host-performance.py)
# storage13 1.64: auditd, AppArmor, AIDE, Lynis and sudo in the guest, for the host security lab
# (lab/sre/_DRAFT_misc/host-security.py); 1.63 is podman13
# storage13 1.65: targetcli, open-iscsi, multipath-tools and sg3-utils in the guest, SCSI and the iSCSI target in its kernel, for the
# iSCSI lab (lab/sre/_DRAFT_misc/iscsi.py); each guest has a machine id of its own
# wifi13 1.64: a new image, a guest as that of storage13 with the simulated radios of Linux, hostapd and wpa_supplicant, for the
# Wi-Fi lab (lab/sre/_DRAFT_misc/wifi.py), FROM base13; amd64 only; nothing is built FROM wifi13
# podman13 1.63: a new image, a guest as that of storage13 with Podman, skopeo, Docker's client and the Docker Hub images of the
# labs, for the Podman labs (lab/sre/_DRAFT_misc/podman1.py, podman2.py, podman3.py) with every engine, FROM base13; amd64 only;
# nothing is built FROM podman13
# cdev13 1.68: a new image, gcc, the headers of OpenSSL, gdb, valgrind and the manual pages of the system calls, for the lab of
# sockets in C (lab/sre/_DRAFT_misc/sockets-c.py), FROM init13; nothing is built FROM cdev13

IMAGES := base13 init13 netdev13 identity13 proxy13 web13 monitoring13 observability13 voip13 scan13 nsm13 devops13 mobile13 ad13 mongo13 storage13 podman13 wifi13 security13 cdev13 base12 init12

.PHONY: all $(IMAGES) push $(addprefix push-,$(IMAGES)) help docker-hub-images

all: $(IMAGES)

# $(call version,<image>): the version of an image, its own when it has one, else VERSION
version = $(or $(VERSION_$(1)),$(VERSION))

# The recipe of a rule `<image>: <parent>`: the image is built at its version, FROM its parent at
# the version of the parent (PARENT_VERSION; base13 and base12 have no parent image of ours).
# CONTEXTS_<image> names the other directories of images/ whose files its Dockerfile copies (COPY --from=<directory>).
# NAMESPACE names the image built and the one it is built FROM (a test build under another
# namespace never takes a parent from, nor replaces an image of, the published one).
BUILD = docker build --build-arg VERSION=$(call version,$@) --build-arg NAMESPACE=$(NAMESPACE) \
	$(if $<,--build-arg PARENT_VERSION=$(call version,$<)) \
	$(foreach directory,$(CONTEXTS_$@),--build-context $(directory)=$(directory)) -t $(NAMESPACE)/$@:$(call version,$@) $@

# Debian 13 (trixie) images, those of the labs: base13 on debian:13 (kathara/base is still
# Debian 12), init13 = base13 + a genuine systemd.
base13:
	$(BUILD)

init13: base13
	$(BUILD)

# The network devices without systemd: FRR, the multicast tools, lldpd, stayrtr, Open vSwitch +
# OS-Ken (with the applications simple_switch_13 and ofctl_rest written again for it, see
# netdev13/Dockerfile) and chrony (always -x: the NTP lab's machines must not be privileged, a
# privileged container may change the clock of the host).
netdev13: base13
	$(BUILD)

# Directory, authentication and mail: the LDAP clients, Postfix / Dovecot / OpenDKIM, FreeRADIUS,
# hostapd / wpa_supplicant, the MIT Kerberos KDC and the PAM modules.
identity13: init13
	$(BUILD)

proxy13: init13
	$(BUILD)

# The web hosting lab: PHP-FPM 8.4 and its extensions, MariaDB 11.8, Debian's WordPress 6.8 (Apache
# and nginx come from base13), nothing autostarts.
web13: init13
	$(BUILD)

monitoring13: init13
	$(BUILD)

# The observability lab: Grafana OSS, Loki, Alloy, the OpenTelemetry Collector (.deb of their GitHub releases)
# and Jaeger v2 (tarball), pinned by SHA-256, on top of monitoring13 (its Prometheus and Alertmanager);
# observability13/cache/ holds them for a build host without access to GitHub.
observability13: monitoring13
	$(BUILD)

# Asterisk is compiled from its sources (see voip13/Dockerfile: a few minutes, and what to put in
# voip13/cache/ on a build host without access to downloads.asterisk.org and GitHub).
voip13: init13
	$(BUILD)

# The legacy services of the scanning and hardening lab (vsftpd, telnetd under inetd, snmpd, Redis,
# tftpd-hpa) and ndiff, on init13: its hardening targets run them under systemd.
scan13: init13
	$(BUILD)

# The network security monitoring lab: Zeek 9.0 LTS (zeek-9.0-core + zeekctl-9.0 from upstream's OBS
# repository, under /opt/zeek) and the Cowrie honeypot (3.1.8 from PyPI in a virtual environment,
# run by the user cowrie from /opt/cowrie, unit not enabled), on init13; nsm13/cache/ holds the .deb
# and the wheels for a build host without access to download.opensuse.org / PyPI.
nsm13: init13
	$(BUILD)

# A Docker host inside a lab machine (the Docker and Docker Compose labs), the developer workstation
# of the Vagrant lab and the control node of the Ansible lab: docker-ce, containerd, the compose and
# buildx plugins from download.docker.com (or devops13/cache/*.deb), the Docker Hub images of
# DOCKER_HUB_IMAGES saved as tarballs (the lab machines have no Internet access), vagrant (docker
# provider) with a small Debian 13 box root filesystem built from debian:13-slim, ansible-core and
# the community collections (see devops13/Dockerfile).
devops13: init13 docker-hub-images
	$(BUILD)

# The mobile networks lab (5g-core.py): the 5G functions of Open5GS from the project's OBS repository, MongoDB
# (its subscriber database: mongodb-org-server and mongosh, .deb pinned by SHA-256) and UERANSIM, the gNB and
# UE simulator, built from its sources in a build stage; nothing autostarts.  amd64 only (neither repository
# has an arm64 build for Debian 13); mobile13/cache/ holds the downloads for a build host without access to
# download.opensuse.org, repo.mongodb.org and GitHub.
mobile13: init13
	$(BUILD)

# The Active Directory lab (samba-ad.py): Samba as a domain controller, winbind and sssd with realmd for the
# members, the Kerberos clients and Apache's mod_auth_gssapi, on init13; nothing autostarts.  Not in
# identity13: samba-ad-dc and winbind come with changes of PAM and nsswitch that its other labs would feel.  The controllers
# and the members of a domain are guests as that of storage13 (the recipe of the kernel and the files of the system are taken
# there): a sysvol wants the security.* attributes, and the accounts of a domain numbers above 65536.  amd64 only.
CONTEXTS_ad13 := storage13
ad13: init13
	$(BUILD)

# The MongoDB lab (mongodb.py): the server, the router, mongosh and the database tools (.deb of MongoDB's
# repository pinned by SHA-256) and Debian's python3-pymongo, on init13; nothing autostarts.  amd64 only (no
# arm64 build for Debian 13); mongo13/cache/ holds the .deb for a build host without access to repo.mongodb.org.
mongo13: init13
	$(BUILD)

# The labs lvm.py, nfs.py, quic.py, file-services.py and isp-access.py: /usr/local/lib/sre-guest holds a User Mode Linux
# kernel (compiled from the Debian 13 sources of the day of the build, storage13/kernel/: some minutes) and the system it
# runs, a Debian 13 made in stages of the same Dockerfile (lvm2, mdadm, cryptsetup, the NFS server, mount.cifs, pppd...):
# device-mapper, md, nfsd, cifs, PPP and nftables of a kernel of their own, in a machine without any privilege.  amd64 only.
storage13: base13
	$(BUILD)

# The Wi-Fi lab (wifi.py): a guest as that of storage13 (the recipe of its kernel is taken there) whose kernel also has the wireless
# stack and its simulated radios, with hostapd, wpa_supplicant and iw.  amd64 only.
CONTEXTS_wifi13 := storage13
wifi13: base13
	$(BUILD)

# The Podman labs (podman1.py, podman2.py, podman3.py): a guest as that of storage13 (the recipe of its kernel and the files of
# its system are taken there) with Podman, skopeo, Docker's client and the Docker Hub tarballs of devops13/cache/: subordinate
# ids, bridges and mounts of a kernel of its own, in a machine without any privilege.  amd64 only.
CONTEXTS_podman13 := storage13 devops13
podman13: base13 docker-hub-images
	$(BUILD)

# The layer-2 / IPv6 LAN-security labs (lan-attacks2.py, lan-attacks3.py): base13 + the offensive
# command-line tools (dsniff / macof, thc-ipv6, dhcpig, macchanger, sslsplit, and yersinia built
# from source best-effort), kept out of the universal base13 that every other lab uses.  ~5 MB.
security13: base13
	$(BUILD)

# The lab of sockets in C (sockets-c.py): gcc with its checkers of memory, the headers of OpenSSL, gdb, valgrind and the
# manual pages of the system calls, on init13 (one of its machines runs a program as a service).  About 330 MB.
cdev13: init13
	$(BUILD)

# The Docker Hub images shipped in the devops13 image and in the guest of podman13: one `docker save` per tag into
# devops13/cache/ (<repository>_<tag>.tar), pulled through the build host's own Docker daemon (its registry mirror
# and proxy apply), for the architecture of that daemon.  A tarball already there is kept.  The
# tags are pinned: the labs name only the aliases that devops13/sre-docker-load gives them
# (nginx:alpine, python:alpine, redis:alpine, alpine, busybox, registry, hello-world).
DOCKER_HUB_IMAGES ?= hello-world:latest alpine:3.24 busybox:1.38 nginx:1.30-alpine python:3.14-alpine \
	redis:8.6-alpine registry:3
# The images of the Kubernetes lab that the Docker labs do not use, saved the same way into
# devops13/cache/kube/ (k3s imports them; sre-docker-load does not see them).
KUBE_HUB_IMAGES ?= traefik/whoami:v1.11.0 traefik/whoami:v1.12.0
docker-hub-images:
	@arch=$$(docker version --format '{{.Server.Arch}}'); mkdir -p devops13/cache/kube; \
	for image in $(DOCKER_HUB_IMAGES) $(addprefix kube/,$(KUBE_HUB_IMAGES)); do \
		dir=devops13/cache; case "$$image" in kube/*) dir=devops13/cache/kube; image=$${image#kube/};; esac; \
		file=$$dir/$$(echo "$$image" | tr ':/' '_-').tar; \
		if [ -s "$$file" ]; then echo "$$file: kept"; continue; fi; \
		docker pull -q --platform linux/$$arch "$$image" \
		&& docker save --platform linux/$$arch -o "$$file.part" "$$image" \
		&& mv "$$file.part" "$$file" && echo "$$file: saved" \
		|| { rm -f "$$file.part"; exit 1; }; \
	done

# Debian 12 (bookworm) images, kept for the labs that still name them: base12 on kathara/base,
# init12 = base12 + a genuine systemd.  No other image is built from them any more.
base12:
	$(BUILD)

init12: base12
	$(BUILD)

PUSH_TARGETS := $(addprefix push-,$(IMAGES))

push: $(PUSH_TARGETS)

$(PUSH_TARGETS): push-%:
	docker push $(NAMESPACE)/$*:$(call version,$*)

help:
	@echo "Targets:"
	@echo "  all (default)     build base13 + init13 + netdev13 + identity13 + proxy13 + web13 + monitoring13 + observability13 + voip13 + scan13 + nsm13 + devops13 + mobile13 + ad13 + mongo13 + storage13 + podman13 + wifi13 + cdev13 + base12 + init12"
	@echo "  base13 | init13 | netdev13 | identity13 | proxy13 | web13 | monitoring13 | observability13 | voip13 | scan13 | nsm13 | devops13 | mobile13 | ad13 | mongo13 | storage13 | podman13 | wifi13 | cdev13 | base12 | init12  build one image (deps included)"
	@echo "  docker-hub-images the Docker Hub tarballs of the devops13 and podman13 images (devops13/cache/)"
	@echo "  push              push all images"
	@echo "  push-<name>       push one image"
	@echo "Variables:"
	@echo "  VERSION   = $(VERSION)"
	@echo "  NAMESPACE = $(NAMESPACE)"
	@echo "  VERSION_<image>   the version of one image, when it is not VERSION"
	@$(foreach image,$(IMAGES),$(if $(VERSION_$(image)),echo "  VERSION_$(image) = $(VERSION_$(image))";))
