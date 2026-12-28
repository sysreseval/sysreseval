ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval
FROM ${NAMESPACE}/init13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"

#
# MongoDB image (the lab lab/sre/_DRAFT_misc/mongodb.py), on top of init13.  Debian 13 packages no MongoDB:
#
#   - mongodb-org-server (mongod, unit mongod, /etc/mongod.conf, data in /var/lib/mongodb, log in
#     /var/log/mongodb/mongod.log, user mongodb), mongodb-org-mongos (the router of a sharded cluster, no unit),
#     mongodb-mongosh (the shell) and mongodb-database-tools (mongodump, mongorestore, mongoimport, mongoexport,
#     bsondump, mongostat, mongotop, mongofiles): the .deb of repo.mongodb.org, pinned by SHA-256;
#   - python3-pymongo and python3-bson, the Python driver, from Debian.
#
# About 1 GB above init13 (the server 306 MB, mongosh 282 MB, mongos 225 MB, the tools).  amd64 only:
# MongoDB publishes neither the server nor mongos for Debian on arm64.  mongod needs a processor with AVX.
#
# The WiredTiger cache is set to 256 MB, the smallest value: by default it follows the memory of the host, which a
# lab machine sees whole.  mongod does not start by itself when the entrypoint is /sbin/init (the lab's states or the
# students start it).
#
# Without access to repo.mongodb.org, the files dropped in cache/ are used (see cache/README).
#
#   _machine_specs = {
#        'db1': {"privileged": True,
#                "entrypoint": "/sbin/init",
#                "image": sre_docker_image("mongo13")},
#       .....
#   }
#
# A machine may use the image without /sbin/init (then only the clients matter: mongosh, the tools, pymongo).
#

ENV SRE_VERSION="sre/mongo13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"

ARG DEBIAN_FRONTEND="noninteractive"

ARG MONGODB_REPO=https://repo.mongodb.org/apt/debian/dists/trixie/mongodb-org/9.0/main/binary-amd64
ARG MONGODB_VERSION=9.0.9
ARG MONGODB_SERVER_SHA256=1fb8581cb68ed22d94f4d4e245d235562dec386d20797888fc6bfe90f1d6ce78
ARG MONGODB_MONGOS_SHA256=d0a63e43c2c72b8fb04c6f33bf1979f4158fff8f97155de87dadc682bd08bd04
ARG MONGOSH_VERSION=2.14.4
ARG MONGOSH_SHA256=64f0bcabf73ede5bd3d48406d74a692c48ef31f4a38bfb3937bc8c0a3796a848
ARG MONGODB_TOOLS_VERSION=100.20.1
ARG MONGODB_TOOLS_SHA256=6c6d3905f98937168c33ea09bdab733156d653bfe196cad2479204f5337b216f

# Only Debian's repository is read: the others of base13 bring nothing here.  The apt lists and caches are removed in
# the same step (a later step would leave them in this layer).
RUN --mount=type=bind,source=cache,target=/cache \
    set -e; arch=$(dpkg --print-architecture); \
    if [ "$arch" != amd64 ]; then \
        echo "mongo13: amd64 only (no MongoDB server for Debian 13 on $arch)" >&2; exit 1; \
    fi; \
    mkdir -p /tmp/mongo; cd /tmp/mongo; \
    fetch() { \
        if [ -s "/cache/$1" ]; then cp "/cache/$1" "$1"; else curl -fsSL -o "$1" "$MONGODB_REPO/$1"; fi; \
        echo "$2  $1" | sha256sum -c -; \
    }; \
    fetch mongodb-org-server_${MONGODB_VERSION}_amd64.deb "$MONGODB_SERVER_SHA256"; \
    fetch mongodb-org-mongos_${MONGODB_VERSION}_amd64.deb "$MONGODB_MONGOS_SHA256"; \
    fetch mongodb-mongosh_${MONGOSH_VERSION}_amd64.deb "$MONGOSH_SHA256"; \
    fetch mongodb-database-tools_${MONGODB_TOOLS_VERSION}_amd64.deb "$MONGODB_TOOLS_SHA256"; \
    debian="-o Dir::Etc::SourceList=/etc/apt/sources.list.d/debian.sources -o Dir::Etc::SourceParts=-"; \
    apt-get $debian update; \
    apt-get $debian install -y --no-install-recommends ./*.deb python3-pymongo python3-bson python3-bson-ext \
        python3-pymongo-ext; \
    cd /; rm -rf /tmp/mongo; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/tmp/*

# A small cache; the unit off (enable / disable still work on it); the versions.
RUN set -e; conf=/etc/mongod.conf; \
    grep -q '^#  wiredTiger:$' "$conf"; \
    sed -i 's/^#  wiredTiger:$/  wiredTiger:\n    engineConfig:\n      cacheSizeGB: 0.25/' "$conf"; \
    grep -q '^      cacheSizeGB: 0.25$' "$conf"; \
    rm -f /etc/systemd/system/multi-user.target.wants/mongod.service; \
    systemctl enable mongod >/dev/null 2>&1; systemctl disable mongod >/dev/null 2>&1; \
    test ! -e /etc/systemd/system/multi-user.target.wants/mongod.service; \
    id mongodb >/dev/null; test -z "$(ls -A /var/lib/mongodb)"; \
    mongod --version | grep -q "v${MONGODB_VERSION}"; \
    mongos --version | grep -q "v${MONGODB_VERSION}"; \
    test "$(mongosh --version)" = "${MONGOSH_VERSION}"; \
    mongodump --version | grep -q "${MONGODB_TOOLS_VERSION}"; \
    python3 -c 'import bson, pymongo; assert pymongo.has_c() and bson.has_c()'

WORKDIR /

VOLUME /hosthome
VOLUME /shared
