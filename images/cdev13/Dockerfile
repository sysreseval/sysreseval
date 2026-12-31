ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval
FROM ${NAMESPACE}/init13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"

#
# C development image (the lab lab/sre/_DRAFT_misc/sockets-c.py): Debian 13's packages, about 330 MB on top
# of init13, of which gcc is more than the half.  make, strace, nano and vim are already in base13.
#
#   - gcc 14 and libc6-dev; the checkers of memory and of undefined behaviour (-fsanitize=address,undefined)
#     come with it;
#   - manpages-dev (sections 2 and 3: man 2 recv, man 3 getaddrinfo) and manpages (man 7 tcp);
#   - libssl-dev (the headers of OpenSSL);
#   - gdb, and valgrind with libc6-dbg, without which valgrind refuses to start.
#
# A machine may use the image without /sbin/init (where programs are written, the hidden machine that compiles
# and runs their copies), or as an init machine (where a program becomes a service):
#
#   _machine_specs = {
#        'prod': {"privileged": True,
#                 "entrypoint": "/sbin/init",
#                 "image": sre_docker_image("cdev13")},
#       .....
#   }
#

ENV SRE_VERSION="sre/cdev13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"

ARG DEBIAN_FRONTEND="noninteractive"
# (the apt lists and caches are removed in the same step: a later step would leave them in this layer)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    libssl-dev \
    manpages \
    manpages-dev \
    gdb \
    libc6-dbg \
    valgrind \
 && apt-get clean \
 && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*

# What the lab relies on: a program with threads, OpenSSL and the checkers can be built (not run: the memory layout
# of the build host may refuse them), valgrind starts, the pages of the system calls are there.
RUN printf '%s\n' '#include <openssl/ssl.h>' '#include <pthread.h>' 'int main(void) { return SSL_library_init() != 1; }' \
      > /tmp/check.c \
 && gcc -Wall -Werror -pthread /tmp/check.c -o /tmp/check -lssl -lcrypto && /tmp/check \
 && gcc -fsanitize=address,undefined /tmp/check.c -o /tmp/check-memory -lssl -lcrypto \
 && valgrind -q --error-exitcode=9 /bin/true \
 && man -w 2 recv 3 getaddrinfo 7 tcp > /dev/null \
 && rm -f /tmp/check /tmp/check-memory /tmp/check.c

WORKDIR /

VOLUME /hosthome
VOLUME /shared
