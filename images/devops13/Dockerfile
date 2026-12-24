ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval

#
# DevOps image (the labs lab/sre/_DRAFT_misc/docker.py, docker-compose.py, vagrant.py,
# ansible.py, kubernetes.py, cicd.py, podman1/2/3.py, opentofu.py and openbao.py): a Docker host of
# its own inside a lab machine, Vagrant with its docker provider, an Ansible control node, k3s,
# Forgejo, Podman (rootful and rootless, with Quadlet; see the Podman layer near the end), OpenTofu
# and OpenBao (the last layer).
#
# The Docker hosts and the Vagrant workstation run as init machines (containerd and dockerd under a
# genuine systemd), privileged (a Docker daemon needs it):
#
#   _machine_specs = {
#        'docker1': {"privileged": True,
#                    "entrypoint": "/sbin/init",
#                    "image": sre_docker_image("devops13")},
#       .....
#   }
#
# The Ansible control node uses the image without /sbin/init, not privileged, with `'weight': 1`
# (params.image_weights counts a running Docker daemon); its managed nodes are plain init13
# machines (sshd + python3 + sudo are enough for Ansible).
#
# Docker: Docker's own repository (download.docker.com), not Debian's docker.io: docker-ce 29 with
# the containerd image store, the compose plugin, buildx; installed without the recommended
# packages.  Without access to download.docker.com, the packages dropped in cache/ (see
# cache/README).  No /etc/docker/daemon.json: the Docker labs use the defaults (a lab that wants
# other address pools writes its own file before starting the daemon, as the Vagrant lab does).
#
# AppArmor: the inner containerd and dockerd run with `container=docker` in their environment
# (drop-ins below), the docker-in-docker case of containerd's apparmor.HostSupports(): on a host
# whose kernel enforces AppArmor they neither load their docker-default profile (it would replace
# the host's, which the Kathara containers use: profiles are global to the kernel) nor apply one.
# The machine itself is privileged, hence unconfined.
#
# /var/lib/docker and /var/lib/containerd are VOLUMEs: Docker gives the container anonymous
# volumes there, directories of the host's own filesystem on which the inner daemon can use
# overlayfs (overlay2 refuses an overlayfs backing filesystem, the root of a container).  Kathara
# removes the container with its anonymous volumes (remove(v=True)), and so does `sre stop` for
# the leftovers of a lab.
#
# The lab machines have no Internet access: the Docker Hub images the labs use are shipped as
# `docker save` tarballs in /usr/local/share/sre-docker-images/ (made by `make docker-hub-images`
# of images/Makefile into cache/), loaded by /usr/local/sbin/sre-docker-load once the daemon runs.
# Docker and containerd do not start at boot: the labs start them.
#
# Vagrant: Debian 13's vagrant 2.3.7 (a git snapshot of 2023-07-31 calling itself 2.3.8.dev,
# still under the MPL: HashiCorp's later releases are under the BSL), fuse-overlayfs (the storage
# driver of last resort), zstd.  No hypervisor: Vagrant's default provider is set to docker
# (VAGRANT_DEFAULT_PROVIDER).  The box: a small Debian 13 root filesystem (debian:13-slim + sshd,
# sudo, python3, nginx, curl, iproute2...) with the user `vagrant` (sudo without password,
# Vagrant's insecure public key), stored as /usr/share/sre-vagrant/debian13-rootfs.tar.zst.  The
# lab imports it into the inner daemon (`docker import`) and adds the Vagrant box that names the
# image (a docker box: a metadata.json and a Vagrantfile).
#
# Ansible: Debian 13's ansible-core 2.19 (the engine and the ansible.builtin modules; also the
# ansible provisioner of Vagrant) and ansible 12 (the community collections: ansible.posix for
# authorized_key / sysctl, community.general...), sshpass (`ansible -k`: password login before the
# keys are installed), python3-passlib (the password_hash filter: Python 3.13 has no crypt module),
# python3-jmespath (json_query), ansible-lint and yamllint.
#
# Kubernetes (the lab lab/sre/_DRAFT_misc/kubernetes.py): k3s (K3S_VERSION below), the single
# binary of the GitHub release checked against its sha256, as /usr/local/bin/k3s with the kubectl
# and crictl links (not ctr: /usr/bin/ctr is the one of Docker's containerd).  Its runtime (the
# containerd, runc, CNI plugins and iptables it unpacks into /var/lib/rancher/k3s/data/ at its first
# run, ~270 MB) is unpacked at build time: every node and every kubectl would do it otherwise.  The
# units k3s.service (server) and k3s-agent.service (agent) of the install script, not enabled, with
# the same container=docker drop-in as Docker (the CRI of k3s's containerd then neither loads nor
# applies an AppArmor profile).  The images of the cluster, in /usr/local/share/sre-k3s-images/
# (the lab links the ones a node needs into /var/lib/rancher/k3s/agent/images/, which k3s imports
# at start): the air-gap archive of the release (CoreDNS, Traefik, metrics-server, local-path,
# klipper-lb / -helm, pause), k3s-node-images.tar (pause, klipper-lb and the busybox of the
# local-path helper pods only, for the workers: made by k3s-node-images.py) and the Docker Hub
# images of KUBE_HUB_IMAGES of images/Makefile (cache/kube/: traefik/whoami); the lab also takes
# busybox and redis from the Docker tarballs.
# The containerd store of k3s is a VOLUME (overlayfs, as for Docker).  Without access to GitHub,
# the k3s binary and the air-gap archive of the release in cache/k3s/ (see cache/README).
#
# CI/CD (the lab lab/sre/_DRAFT_misc/cicd.py, 1.42): Forgejo (FORGEJO_VERSION below, the LTS line)
# and forgejo-runner, the single binaries of their releases checked against their sha256, as
# /usr/local/bin/forgejo and /usr/local/bin/forgejo-runner, with the units forgejo.service and
# forgejo-runner.service (not enabled) and their accounts git and runner (group docker).  The lab
# machines have no Internet access, so what a workflow needs comes with the image:
# /usr/share/sre-cicd/ci-job-rootfs.tar.zst, the root filesystem of the job containers (Debian 13
# slim + git, nodejs for the JavaScript actions, python3 with pytest and flake8, the Docker client
# and buildx, curl, ssh, jq), imported into the runner's Docker daemon by the lab (docker import), and
# /usr/share/sre-cicd/actions-checkout.bundle, the action actions/checkout (tags v4 and CHECKOUT_TAG,
# pinned by commit) that the lab pushes into the forge (DEFAULT_ACTIONS_URL = self).  Also
# git-filter-repo (history rewriting) and sqlite3.  Without access to codeberg.org,
# code.forgejo.org or GitHub, the files in cache/forgejo/ (see cache/README).
#
# Infrastructure as code and secrets (the labs lab/sre/_DRAFT_misc/opentofu.py and openbao.py, 1.45):
# OpenTofu (TOFU_VERSION below) and OpenBao (BAO_VERSION), the Debian packages of their GitHub
# releases checked against their sha256 (neither is packaged in Debian 13), installed as upstream
# lays them out: /usr/bin/tofu; /usr/bin/bao, the account openbao, /etc/openbao/openbao.hcl (the
# package's own example, left as it is), openbao.service (not enabled), /opt/openbao/data.  The
# self-signed certificate and key that the package of OpenBao makes when it is installed are removed
# (every machine of every site would share that key): a lab gives its servers a certificate of its
# own.  The lab machines have no Internet access, so the provider of the OpenTofu lab comes with the
# image: kreuzwerker/docker (DOCKER_PROVIDER_VERSION), unpacked as a filesystem mirror in
# /usr/local/share/sre-tofu/providers/ (registry.opentofu.org/kreuzwerker/docker/<version>/<os>_<arch>/:
# `tofu init` links a project to it instead of copying 75 MB).  That directory is none of those
# OpenTofu searches by itself: naming it in the CLI configuration is part of the lab.  Without access
# to GitHub, the three files in cache/iac/ (see cache/README).
#
# (sre/devops13 merges the former docker13, vagrant13 and ansible13 images, 2026-11-25; k3s added
# for 1.37; Forgejo for 1.42; Podman for 1.44; OpenTofu and OpenBao for 1.45)
#

# --- the tools --------------------------------------------------------------------------------
FROM ${NAMESPACE}/init13:${PARENT_VERSION} AS tools
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"

ENV SRE_VERSION="sre/devops13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"

ARG DEBIAN_FRONTEND="noninteractive"

# Docker's repository: its signing key must hold the fingerprint published on
# https://docs.docker.com/engine/install/debian/ (9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88).
RUN --mount=type=bind,source=cache,target=/cache \
    PACKAGES="docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin"; \
    if ls /cache/docker-ce_*.deb >/dev/null 2>&1; then \
        apt-get update && apt-get install -y --no-install-recommends \
            $(for p in $PACKAGES; do ls /cache/${p}_*_$(dpkg --print-architecture).deb | sort -V | tail -1; done); \
    else \
        install -m 0755 -d /etc/apt/keyrings \
        && curl -fsSL https://download.docker.com/linux/debian/gpg -o /tmp/docker.asc \
        && mkdir -m 700 /tmp/gnupg \
        && gpg --homedir /tmp/gnupg --dry-run --quiet --no-keyring --import --import-options import-show /tmp/docker.asc \
           | grep -q 9DC858229FC7DD38854AE2D88D81803C0EBFCD88 \
        && mv /tmp/docker.asc /etc/apt/keyrings/docker.asc && chmod a+r /etc/apt/keyrings/docker.asc \
        && rm -rf /tmp/gnupg \
        && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian trixie stable" \
           > /etc/apt/sources.list.d/docker.list \
        && apt-get update && apt-get install -y --no-install-recommends $PACKAGES; \
    fi \
    && apt-get clean && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*

# Vagrant and Ansible (Debian's docker.io is not wanted: docker-ce above is the engine).
RUN apt-get update && apt-get install -y --no-install-recommends \
    vagrant \
    fuse-overlayfs \
    zstd \
    ansible \
    ansible-core \
    sshpass \
    python3-passlib \
    python3-jmespath \
    python3-argcomplete \
    ansible-lint \
    yamllint \
    && apt-get clean && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*

# A bug of this Vagrant with Docker >= 24: `network_defined?` of the docker provider reads
# `IPAM.Config.size` of every network, and `docker network inspect` gives `"Config": null` for the
# `host` and `none` networks, so every `private_network` fails with "undefined method `size' for
# nil" (seen as "Error: No such object: preparing").  The same guard as its neighbour
# `network_containing_address` (fixed upstream after 2.3.7); the build fails if the line moved.
RUN f="$(dpkg -L vagrant | grep '/plugins/providers/docker/driver\.rb$')" \
    && sed -i 's/^\( *\)if (config\.size > 0 &&$/\1if (config \&\& config.size > 0 \&\&/' "$f" \
    && grep -q 'if (config && config.size > 0 &&' "$f"

# Nothing starts at boot (the labs start containerd and docker); no docker.socket activation.
RUN rm -f /etc/systemd/system/multi-user.target.wants/docker.service \
    /etc/systemd/system/multi-user.target.wants/containerd.service \
    /etc/systemd/system/sockets.target.wants/docker.socket \
    && for unit in docker containerd; do \
           mkdir -p /etc/systemd/system/$unit.service.d \
           && printf '[Service]\nEnvironment=container=docker\n' > /etc/systemd/system/$unit.service.d/sre-docker-in-docker.conf; \
       done

ENV VAGRANT_DEFAULT_PROVIDER=docker
ENV VAGRANT_CHECKPOINT_DISABLE=1
RUN printf 'export VAGRANT_DEFAULT_PROVIDER=docker\nexport VAGRANT_CHECKPOINT_DISABLE=1\n' > /etc/profile.d/vagrant.sh \
    && printf 'VAGRANT_DEFAULT_PROVIDER=docker\nVAGRANT_CHECKPOINT_DISABLE=1\n' >> /etc/environment

# Vagrant's insecure public key, for the box
RUN mkdir -p /usr/share/sre-vagrant \
    && cp "$(dpkg -L vagrant | grep '/keys/vagrant\.pub$' | head -1)" /usr/share/sre-vagrant/vagrant.pub \
    && grep -q '^ssh-' /usr/share/sre-vagrant/vagrant.pub

# --- the box ----------------------------------------------------------------------------------
FROM debian:13-slim AS box
ARG DEBIAN_FRONTEND="noninteractive"
COPY --from=tools /usr/share/sre-vagrant/vagrant.pub /tmp/vagrant.pub
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    sudo \
    python3 \
    nginx \
    curl \
    ca-certificates \
    iproute2 \
    iputils-ping \
    procps \
    netcat-openbsd \
    less \
    && apt-get clean && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin \
    && useradd -m -s /bin/bash vagrant \
    && echo 'vagrant:vagrant' | chpasswd \
    && printf 'vagrant ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/vagrant && chmod 0440 /etc/sudoers.d/vagrant \
    && visudo -c \
    && install -d -m 700 -o vagrant -g vagrant /home/vagrant/.ssh \
    && install -m 600 -o vagrant -g vagrant /tmp/vagrant.pub /home/vagrant/.ssh/authorized_keys \
    && rm -f /tmp/vagrant.pub /etc/ssh/ssh_host_* \
    && mkdir -p /run/sshd \
    && printf 'UseDNS no\n' > /etc/ssh/sshd_config.d/vagrant.conf \
    && rm -rf /usr/share/doc/* /usr/share/man/* /usr/share/info/* /tmp/* /var/tmp/*

# --- the box as a tarball -----------------------------------------------------------------------
FROM debian:13-slim AS boxtar
COPY --from=box / /rootfs/
RUN apt-get update && apt-get install -y --no-install-recommends zstd \
    && tar -C /rootfs --numeric-owner -cf - . | zstd -19 -T0 -q -o /debian13-rootfs.tar.zst

# --- k3s: the binary and the images of the cluster ----------------------------------------------
FROM tools AS k3s
ARG K3S_VERSION=v1.37.2+k3s1
# the sha256 of sha256sum-<arch>.txt of the release
ARG K3S_SHA256_AMD64=265b3ee6a3198ef14033c63ef46cbb32370d83795199fb6d1b01f21575eddbda
ARG K3S_AIRGAP_SHA256_AMD64=35a5af1e69b57b8b627a4f6b1c29ea104209b661067b8c97fd40dc3f860bfcd2
ARG K3S_SHA256_ARM64=a779ccf1e5e2e33a62f5a29c2f1c0bbf99431e100579d4c10f0aa0742a6aa84b
ARG K3S_AIRGAP_SHA256_ARM64=ca384f1a77aa83024bd82ad26fa4774971adb038e656a3b5b9af926be445a442
COPY k3s-node-images.py /tmp/k3s-node-images.py
RUN --mount=type=bind,source=cache,target=/cache \
    set -e; arch=$(dpkg --print-architecture); \
    case "$arch" in \
        amd64) bin=k3s; sum=$K3S_SHA256_AMD64; airgap_sum=$K3S_AIRGAP_SHA256_AMD64 ;; \
        arm64) bin=k3s-arm64; sum=$K3S_SHA256_ARM64; airgap_sum=$K3S_AIRGAP_SHA256_ARM64 ;; \
        *) echo "no k3s for $arch" >&2; exit 1 ;; \
    esac; \
    airgap=k3s-airgap-images-$arch.tar.zst; \
    url="https://github.com/k3s-io/k3s/releases/download/$(echo "$K3S_VERSION" | sed 's/+/%2B/')"; \
    mkdir -p /k3s/images; \
    for f in $bin $airgap; do \
        if [ -s "/cache/k3s/$f" ]; then cp "/cache/k3s/$f" "/k3s/$f"; else curl -fsSL -o "/k3s/$f" "$url/$f"; fi; \
    done; \
    echo "$sum  /k3s/$bin" | sha256sum -c -; \
    echo "$airgap_sum  /k3s/$airgap" | sha256sum -c -; \
    if [ "$bin" != k3s ]; then mv "/k3s/$bin" /k3s/k3s; fi; chmod 0755 /k3s/k3s; \
    mv "/k3s/$airgap" /k3s/images/k3s-airgap-images.tar.zst; \
    zstd -q -dc /k3s/images/k3s-airgap-images.tar.zst > /tmp/airgap.tar; \
    python3 /tmp/k3s-node-images.py /tmp/airgap.tar /k3s/images/k3s-node-images.tar \
        rancher/mirrored-pause rancher/klipper-lb rancher/mirrored-library-busybox; \
    chmod 0644 /k3s/images/*; \
    rm -f /tmp/airgap.tar /tmp/k3s-node-images.py

# --- Forgejo, forgejo-runner and the action actions/checkout -----------------------------------
FROM tools AS forgejo
ARG FORGEJO_VERSION=15.0.13
ARG FORGEJO_RUNNER_VERSION=12.13.3
# the sha256 of the .xz files of the releases (their .xz.sha256 assets)
ARG FORGEJO_SHA256_AMD64=ffa48304720879a7a1b104dd63807d32f657778962a0e3d312abb08043ada15b
ARG FORGEJO_SHA256_ARM64=84e7340a5e70e5bf76d08f50653af9083113e77728ed10e22377fe8c5aeb3265
ARG FORGEJO_RUNNER_SHA256_AMD64=27c0e3316610529056bf77527286182ac4224cd07e413222d99e975e6f86c4cc
ARG FORGEJO_RUNNER_SHA256_ARM64=785754e2f88443c7fd89bfe8a6893b631df05f9b976aa64c2a00799afdebd3fe
# actions/checkout: the tag and its commit (the moving tag v4 of the bundle is set to this commit)
ARG CHECKOUT_TAG=v4.4.0
ARG CHECKOUT_COMMIT=11d5960a326750d5838078e36cf38b85af677262
RUN --mount=type=bind,source=cache,target=/cache \
    set -e; arch=$(dpkg --print-architecture); \
    case "$arch" in \
        amd64) forgejo_sum=$FORGEJO_SHA256_AMD64; runner_sum=$FORGEJO_RUNNER_SHA256_AMD64 ;; \
        arm64) forgejo_sum=$FORGEJO_SHA256_ARM64; runner_sum=$FORGEJO_RUNNER_SHA256_ARM64 ;; \
        *) echo "no Forgejo for $arch" >&2; exit 1 ;; \
    esac; \
    mkdir -p /forgejo && cd /forgejo; \
    forgejo=forgejo-$FORGEJO_VERSION-linux-$arch; runner=forgejo-runner-$FORGEJO_RUNNER_VERSION-linux-$arch; \
    if [ -s "/cache/forgejo/$forgejo.xz" ]; then cp "/cache/forgejo/$forgejo.xz" .; \
    else curl -fsSL -o "$forgejo.xz" "https://codeberg.org/forgejo/forgejo/releases/download/v$FORGEJO_VERSION/$forgejo.xz"; fi; \
    if [ -s "/cache/forgejo/$runner.xz" ]; then cp "/cache/forgejo/$runner.xz" .; \
    else curl -fsSL -o "$runner.xz" "https://code.forgejo.org/forgejo/runner/releases/download/v$FORGEJO_RUNNER_VERSION/$runner.xz"; fi; \
    echo "$forgejo_sum  $forgejo.xz" | sha256sum -c -; \
    echo "$runner_sum  $runner.xz" | sha256sum -c -; \
    xz -d "$forgejo.xz" "$runner.xz"; mv "$forgejo" forgejo; mv "$runner" forgejo-runner; chmod 0755 forgejo forgejo-runner; \
    if [ -s /cache/forgejo/actions-checkout.bundle ]; then git clone -q --bare /cache/forgejo/actions-checkout.bundle /tmp/checkout.git; \
    else git clone -q --bare https://github.com/actions/checkout /tmp/checkout.git; fi; \
    test "$(git -C /tmp/checkout.git rev-parse "$CHECKOUT_TAG^{commit}")" = "$CHECKOUT_COMMIT"; \
    git -C /tmp/checkout.git tag -f v4 "$CHECKOUT_COMMIT" >/dev/null; \
    git -C /tmp/checkout.git bundle create /forgejo/actions-checkout.bundle v4 "$CHECKOUT_TAG"; \
    chmod 0644 /forgejo/actions-checkout.bundle; rm -rf /tmp/checkout.git

# --- OpenTofu, its Docker provider and OpenBao --------------------------------------------------
FROM tools AS iac
ARG TOFU_VERSION=1.13.13
# the sha256 of tofu_<version>_SHA256SUMS of the release
ARG TOFU_SHA256_AMD64=c0983e38102c6fd474dfde71bd073f39f8678b7f6c1a33a181b91794271df4fd
ARG TOFU_SHA256_ARM64=a5cb0c631d5eb9e79ecff140c95f0e645638660e0dc33d7a5b81fe1197e9a7ed
ARG DOCKER_PROVIDER_VERSION=4.7.0
# the sha256 of terraform-provider-docker_<version>_SHA256SUMS of the release
ARG DOCKER_PROVIDER_SHA256_AMD64=8169b9fed00c32db386a9cc0def03bfb654376f11bf6028ab1ac9516408ff6ef
ARG DOCKER_PROVIDER_SHA256_ARM64=58f6556d86ddedfbd277f0420666a2745ba85767fd5b97ced6564ff4a485d01e
ARG BAO_VERSION=2.7.4
# the sha256 of checksums.txt of the release
ARG BAO_SHA256_AMD64=7798f67147dbde874f3169ded29fa1fb9978034a5eda2f03c190e2f8e4361816
ARG BAO_SHA256_ARM64=c501729c5ce7f585672657e6ca47f7d04af07c87d51ea2268e3ebbf4c5ca62a1
RUN --mount=type=bind,source=cache,target=/cache \
    set -e; arch=$(dpkg --print-architecture); \
    case "$arch" in \
        amd64) tofu_sum=$TOFU_SHA256_AMD64; provider_sum=$DOCKER_PROVIDER_SHA256_AMD64; bao_sum=$BAO_SHA256_AMD64 ;; \
        arm64) tofu_sum=$TOFU_SHA256_ARM64; provider_sum=$DOCKER_PROVIDER_SHA256_ARM64; bao_sum=$BAO_SHA256_ARM64 ;; \
        *) echo "no OpenTofu / OpenBao for $arch" >&2; exit 1 ;; \
    esac; \
    mkdir -p /iac && cd /iac; \
    tofu=tofu_${TOFU_VERSION}_$arch.deb; bao=openbao_${BAO_VERSION}_linux_$arch.deb; \
    provider=terraform-provider-docker_${DOCKER_PROVIDER_VERSION}_linux_$arch.zip; \
    fetch() { if [ -s "/cache/iac/$1" ]; then cp "/cache/iac/$1" .; else curl -fsSL -o "$1" "$2/$1"; fi; }; \
    fetch "$tofu" "https://github.com/opentofu/opentofu/releases/download/v$TOFU_VERSION"; \
    fetch "$provider" "https://github.com/kreuzwerker/terraform-provider-docker/releases/download/v$DOCKER_PROVIDER_VERSION"; \
    fetch "$bao" "https://github.com/openbao/openbao/releases/download/v$BAO_VERSION"; \
    echo "$tofu_sum  $tofu" | sha256sum -c -; \
    echo "$provider_sum  $provider" | sha256sum -c -; \
    echo "$bao_sum  $bao" | sha256sum -c -; \
    mv "$tofu" tofu.deb; mv "$bao" openbao.deb; \
    dir=providers/registry.opentofu.org/kreuzwerker/docker/$DOCKER_PROVIDER_VERSION/linux_$arch; \
    mkdir -p "$dir"; python3 -m zipfile -e "$provider" "$dir"; rm "$provider"; \
    chmod 0755 "$dir"/terraform-provider-docker_v*; chmod -R a+rX,go-w providers

# --- the root filesystem of the CI job containers ----------------------------------------------
FROM debian:13-slim AS cijob
ARG DEBIAN_FRONTEND="noninteractive"
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    openssh-client \
    nodejs \
    python3 \
    python3-pytest \
    flake8 \
    docker-cli \
    docker-buildx \
    jq \
    zstd \
    xz-utils \
    && apt-get clean && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin \
    && rm -rf /usr/share/doc/* /usr/share/man/* /usr/share/info/* /tmp/* /var/tmp/* \
    && node --version && python3 -m pytest --version && flake8 --version && docker --version

FROM debian:13-slim AS cijobtar
COPY --from=cijob / /rootfs/
RUN apt-get update && apt-get install -y --no-install-recommends zstd \
    && tar -C /rootfs --numeric-owner -cf - . | zstd -19 -T0 -q -o /ci-job-rootfs.tar.zst

# --- the image ----------------------------------------------------------------------------------
FROM tools

# The Docker Hub images and their loader, the box.
# (the modes set by COPY itself: a chmod in a later step would copy the 300 MB into a new layer)
COPY --chmod=0644 cache/*.tar /usr/local/share/sre-docker-images/
COPY --chmod=0755 sre-docker-load /usr/local/sbin/sre-docker-load
COPY --from=boxtar /debian13-rootfs.tar.zst /usr/share/sre-vagrant/debian13-rootfs.tar.zst
COPY check-tarballs.py /tmp/check-tarballs.py

# The tools answer, the drop-ins are there, every tarball is an image of this architecture and the
# box is a sound archive (the build fails otherwise).
RUN docker --version && dockerd --version && containerd --version && docker compose version \
    && docker buildx version \
    && grep -q '^Environment=container=docker$' /etc/systemd/system/docker.service.d/sre-docker-in-docker.conf \
    && grep -q '^Environment=container=docker$' /etc/systemd/system/containerd.service.d/sre-docker-in-docker.conf \
    && python3 /tmp/check-tarballs.py /usr/local/share/sre-docker-images "$(dpkg --print-architecture)" \
    && rm -f /tmp/check-tarballs.py \
    && vagrant --version \
    && ansible --version >/dev/null \
    && ansible-doc -t module ansible.posix.sysctl >/dev/null \
    && ansible-doc -t module ansible.posix.authorized_key >/dev/null \
    && zstd -t -q /usr/share/sre-vagrant/debian13-rootfs.tar.zst

# k3s: the binary, its units (not enabled) and the images of the cluster; its runtime unpacked
# once here (the first `k3s kubectl` unpacks it into /var/lib/rancher/k3s/data/<hash>/).
COPY --from=k3s /k3s/k3s /usr/local/bin/k3s
COPY --from=k3s /k3s/images/ /usr/local/share/sre-k3s-images/
COPY --chmod=0644 cache/kube/*.tar /usr/local/share/sre-k3s-images/
COPY --chmod=0644 k3s.service k3s-agent.service /etc/systemd/system/
COPY check-tarballs.py /tmp/check-tarballs.py
RUN ln -s k3s /usr/local/bin/kubectl && ln -s k3s /usr/local/bin/crictl \
    && for unit in k3s k3s-agent; do \
           mkdir -p /etc/systemd/system/$unit.service.d \
           && printf '[Service]\nEnvironment=container=docker\n' > /etc/systemd/system/$unit.service.d/sre-docker-in-docker.conf; \
       done \
    && k3s --version && kubectl version --client >/dev/null \
    && ls -d /var/lib/rancher/k3s/data/*/bin/containerd \
    && rm -f /var/lib/rancher/k3s/data/.lock \
    && ! ls /etc/systemd/system/multi-user.target.wants/ | grep -q k3s \
    && python3 /tmp/check-tarballs.py /usr/local/share/sre-k3s-images "$(dpkg --print-architecture)" \
    && rm -f /tmp/check-tarballs.py

# CI/CD: Forgejo and its runner (units not enabled), their accounts, the job root filesystem and
# actions/checkout; git-filter-repo and sqlite3.
RUN apt-get update && apt-get install -y --no-install-recommends \
    git-filter-repo \
    sqlite3 \
    && apt-get clean && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*
COPY --from=forgejo /forgejo/forgejo /forgejo/forgejo-runner /usr/local/bin/
COPY --from=forgejo /forgejo/actions-checkout.bundle /usr/share/sre-cicd/
COPY --from=cijobtar /ci-job-rootfs.tar.zst /usr/share/sre-cicd/
COPY --chmod=0644 forgejo.service forgejo-runner.service /etc/systemd/system/
RUN useradd --system --home-dir /var/lib/forgejo --create-home --shell /bin/bash --comment Forgejo git \
    && useradd --system --home-dir /var/lib/forgejo-runner --create-home --shell /usr/sbin/nologin \
           --groups docker --comment "Forgejo runner" runner \
    && install -d -m 0750 -o root -g git /etc/forgejo \
    && forgejo --version && forgejo-runner --version && git filter-repo --version \
    && zstd -t -q /usr/share/sre-cicd/ci-job-rootfs.tar.zst \
    && git bundle list-heads /usr/share/sre-cicd/actions-checkout.bundle | grep -q ' refs/tags/v4$' \
    && ! ls /etc/systemd/system/multi-user.target.wants/ | grep -q forgejo

# Podman (the labs podman1.py, podman2.py, podman3.py, 1.44): Debian 13's podman 5.4, skopeo,
# podman-compose, crun, conmon, netavark + aardvark-dns, passt (the rootless network), uidmap
# (newuidmap / newgidmap of the rootless users), catatonit; systemd-container, dbus-user-session and
# libpam-systemd for the user managers of the rootless users (`su -l`, linger, `systemctl --user`).
# Not buildah's CLI (129 MB): `podman build` has it.  The packages enable netavark's DHCP proxy, its
# firewalld reload (for a firewalld the image has not) and machines.target: removed, and no podman unit is
# enabled (podman.socket, podman-restart.service and
# podman-auto-update.timer are the students' work).  containers.conf.d/sre-lab.conf: no AppArmor
# profile, so that the inner Podman never loads its containers-default profile into the host's
# kernel (profiles are global; the docker-in-docker drop-ins above do the same for Docker; not verified
# on a host enforcing AppArmor).  The directory of the Hub tarballs readable by every user (COPY
# --chmod gave it 0644 too): the rootless users load them with sre-podman-load.  The rootful store is
# a VOLUME (overlayfs on the host's filesystem); a rootless store on the overlay root of the machine
# works as it is (overlay; measured with Podman 5.4.2, kernel 6.12, 2026-12-17).
RUN apt-get update && apt-get install -y --no-install-recommends \
    podman \
    skopeo \
    podman-compose \
    crun \
    conmon \
    netavark \
    aardvark-dns \
    passt \
    uidmap \
    catatonit \
    containers-storage \
    golang-github-containers-common \
    systemd-container \
    dbus-user-session \
    libpam-systemd \
    && apt-get clean && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/* \
    && rm -f /etc/systemd/system/default.target.wants/netavark-dhcp-proxy.service \
        /etc/systemd/system/sockets.target.wants/netavark-dhcp-proxy.socket \
        /etc/systemd/system/firewalld.service.wants/netavark-firewalld-reload.service \
        /etc/systemd/system/multi-user.target.wants/machines.target \
    && mkdir -p /etc/containers/containers.conf.d \
    && printf '# sysreseval: no AppArmor profile for the containers of this lab machine (see the image)\n[containers]\napparmor_profile = "unconfined"\n' \
        > /etc/containers/containers.conf.d/sre-lab.conf \
    && chmod 0755 /usr/local/share/sre-docker-images
COPY --chmod=0755 sre-podman-load /usr/local/bin/sre-podman-load
RUN podman --version && skopeo --version && podman-compose --version >/dev/null \
    && test -u /usr/bin/newuidmap && test -u /usr/bin/newgidmap \
    && ! find /etc/systemd/system -name 'podman*' | grep -q . \
    && ! ls /etc/systemd/system/*.wants/ | grep -q -E 'netavark|machines\.target'

# Infrastructure as code and secrets (the labs opentofu.py and openbao.py, 1.45): the packages of
# OpenTofu and OpenBao (bound from their stage: they do not stay in a layer) and the provider mirror.
# The key the package of OpenBao just made is removed; its unit is not enabled.  mariadb-client-core
# (15 MB): the `mariadb` command, with which the accounts that OpenBao creates in a database are
# tried from the machine that asked for them.
COPY --from=iac /iac/providers/ /usr/local/share/sre-tofu/providers/
RUN --mount=type=bind,from=iac,source=/iac,target=/iac \
    apt-get update && apt-get install -y --no-install-recommends mariadb-client-core \
    && apt-get clean && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/* \
    && dpkg -i /iac/tofu.deb /iac/openbao.deb \
    && rm -f /opt/openbao/tls/tls.crt /opt/openbao/tls/tls.key \
    && tofu version && bao version && mariadb --version \
    && test -x "$(ls /usr/local/share/sre-tofu/providers/registry.opentofu.org/kreuzwerker/docker/*/linux_$(dpkg --print-architecture)/terraform-provider-docker_v*)" \
    && id openbao >/dev/null && test -s /etc/openbao/openbao.hcl \
    && test -d /opt/openbao/data && ! ls /opt/openbao/tls/ | grep -q . \
    && ! find /etc/systemd/system -name 'openbao*' | grep -q .

VOLUME /var/lib/docker /var/lib/containerd /var/lib/rancher/k3s/agent/containerd /var/lib/containers
