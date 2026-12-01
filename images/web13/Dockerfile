ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval
FROM ${NAMESPACE}/init13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"

#
# Web hosting and database image (the web hosting lab, lab/sre/_DRAFT_misc/web-hosting.py, and the
# MariaDB lab, lab/sre/_DRAFT_misc/mariadb.py): PHP-FPM 8.4 with the
# extensions WordPress uses (mysql, gd, xml, mbstring, intl, curl, zip), the MariaDB 11.8 server and
# client, and Debian 13's WordPress 6.8 (/usr/share/wordpress, with wp-config-sample.php and the
# examples of /usr/share/doc/wordpress/examples) with its default theme, on top of the init13 image
# so that the daemons run under a genuine systemd (systemctl enable / reload, journalctl).  Apache
# (with mod_php), nginx (nginx.org's package: user nginx) and htpasswd come from the base13 image.
# Declare the machines like the init ones:
#
#   _machine_specs = {
#        'apache': {"privileged": True,
#                   "entrypoint": "/sbin/init",
#                   "image": sre_docker_image("web13")},
#       .....
#   }
#
# A machine may use the image without /sbin/init (then only the clients matter: curl, mariadb).
#

ENV SRE_VERSION="sre/web13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"

ARG DEBIAN_FRONTEND="noninteractive"

# A policy-rc.d refusing every start during the installation: the maintainer scripts of mariadb-server
# and php8.4-fpm would otherwise start their daemons through the init scripts (no systemd runs in a
# build), and the build would stop a running MariaDB at the end of the step.  As in the other init13
# images, nothing starts by itself when the entrypoint is /sbin/init (the students configure and
# start the daemons): the systemd wants links go, the /etc/rc*.d links stay (`systemctl enable`
# hands them to update-rc.d, which aborts without them; checked by the enable / disable at the end).
# The apt lists and caches are removed in the same step: a later step would leave them in this layer.
RUN printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d && chmod 755 /usr/sbin/policy-rc.d \
 && apt-get update && apt-get install -y --no-install-recommends \
    php8.4-fpm \
    php8.4-mysql \
    php8.4-gd \
    php8.4-xml \
    php8.4-mbstring \
    php8.4-intl \
    php8.4-curl \
    php8.4-zip \
    mariadb-server \
    mariadb-client \
    wordpress \
    wordpress-theme-twentytwentyfive \
 && apt-get clean \
 && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/* \
 && rm -f /usr/sbin/policy-rc.d \
 && rm -f /etc/systemd/system/multi-user.target.wants/mariadb.service \
          /etc/systemd/system/multi-user.target.wants/php8.4-fpm.service \
 && for unit in mariadb php8.4-fpm; do \
        systemctl enable $unit >/dev/null 2>&1 && systemctl disable $unit >/dev/null 2>&1 || exit 1; \
    done \
 && ! systemctl is-enabled mariadb >/dev/null 2>&1 \
 && ! systemctl is-enabled php8.4-fpm >/dev/null 2>&1 \
 && php-fpm8.4 -v | head -1 | grep -q "^PHP 8\.4" \
 && mariadbd --version | grep -q "11\.8" \
 && test -f /usr/share/wordpress/wp-config-sample.php \
 && test -d /usr/share/wordpress/wp-content/themes/twentytwentyfive

# Since 1.39 (the MariaDB lab): mariabackup, the physical backups of MariaDB (mariadb-backup, no daemon),
# in a layer of its own so that a host that built 1.38 reuses the layer above.
RUN apt-get update && apt-get install -y --no-install-recommends mariadb-backup \
 && apt-get clean \
 && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/* \
 && mariadb-backup --version 2>&1 | grep -q "11\.8"

WORKDIR /

VOLUME /hosthome
VOLUME /shared
