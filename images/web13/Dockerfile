ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval

#
# Since 1.40: the pool of .deb files of the S103 server project (lab/_DRAFT_IUT/s103-server, a
# directory lab kept out of this repository).  Its `server` machine is an init13 machine from which
# the lab purges what base13 brings of Apache / mod_php; the students install the web server, PHP
# and MariaDB again with apt, from a `mirror` machine of this image that serves this pool (the lab
# machines have no Internet).  The lab's `initial` also installs dbus and systemd-timesyncd from it
# (timedatectl / hostnamectl need the bus; base13 and init13 do not change).
#
# This throwaway stage is FROM the init13 the server runs (the same PARENT_VERSION as the image
# below): it purges exactly what the lab purges (UNPROVISION_PACKAGES of the lab's srelab.py, which
# its test compares with the line below), downloads what `apt install` of the students' packages
# needs on that machine (Recommends included, as apt does by default there), then proves it: the
# same install from the pool alone, offline, succeeds.  A new version of init13 means a new pool:
# build this image again (and give it a new version).
#
FROM ${NAMESPACE}/init13:${PARENT_VERSION} AS s103-pool
ARG DEBIAN_FRONTEND="noninteractive"
# mariadb-client-compat (the `mysql` command, a link to `mariadb`) is downloaded when Debian has it.
RUN printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d && chmod 755 /usr/sbin/policy-rc.d \
 && apt-get purge -y --autoremove apache2 apache2-bin libapache2-mod-php libapache2-mod-php8.4 \
 && apt-get update \
 && extra=$(apt-cache show mariadb-client-compat >/dev/null 2>&1 && echo mariadb-client-compat) \
 && echo "$extra" >/extra-packages \
 && mkdir -p /pool/partial \
 && apt-get install -y --download-only -o Dir::Cache::Archives=/pool/ \
    mariadb-server mariadb-client apache2 php libapache2-mod-php php-mysql dbus systemd-timesyncd $extra \
 && rm -rf /pool/partial /pool/lock \
 && ls /pool/*.deb >/dev/null
# The proof: every other source put aside, the lists removed, the pool as the only repository.
RUN mkdir -p /etc/apt/sources-disabled \
 && mv /etc/apt/sources.list.d/* /etc/apt/sources-disabled/ 2>/dev/null; rm -f /etc/apt/sources.list \
 && rm -rf /var/lib/apt/lists/* \
 && cd /pool && apt-ftparchive packages . >Packages \
 && echo 'deb [trusted=yes] file:/pool ./' >/etc/apt/sources.list.d/pool.list \
 && apt-get update \
 && apt-get install -y mariadb-server mariadb-client apache2 php libapache2-mod-php php-mysql dbus \
    systemd-timesyncd $(cat /extra-packages) \
 && test -x /usr/sbin/apache2 && test -x /usr/sbin/mariadbd && test -x /usr/lib/systemd/systemd-timesyncd \
 && test -f /etc/php/8.4/mods-available/pdo_mysql.ini \
 && apache2ctl -M 2>/dev/null | grep -q php_module \
 && (command -v mysql >/dev/null || echo "NOTE: the pool gives no mysql command (mariadb only)") \
 && rm -f /pool/Packages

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

# Since 1.41 (the web application security lab, lab/sre/_DRAFT_misc/web-attacks.py): ModSecurity
# (the Apache WAF), the OWASP Core Rule Set and sqlmap, in a layer of its own so that a host that
# built 1.40 reuses the layers above.  The security2 module is left DISABLED: the lab's students
# enable and configure the WAF themselves (as the daemons of the other init13 images do not start by
# themselves).  modsecurity-crs ships only its files; libapache2-mod-security2 ships
# modsecurity.conf-recommended (not modsecurity.conf): the students copy it.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libapache2-mod-security2 \
    modsecurity-crs \
    sqlmap \
 && apt-get clean \
 && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/* \
 && a2dismod security2 >/dev/null 2>&1 || true \
 && test -f /etc/modsecurity/modsecurity.conf-recommended \
 && test -f /usr/share/modsecurity-crs/owasp-crs.load \
 && ! test -e /etc/apache2/mods-enabled/security2.load \
 && sqlmap --version >/dev/null 2>&1

# Since 1.51 (the single sign-on lab, lab/sre/_DRAFT_misc/sso.py): LemonLDAP::NG 2.21 (an OpenID
# Connect and SAML provider, portal and command line), the Apache modules mod_auth_openidc and
# mod_auth_mellon, `jose` and python3-jwcrypto, in a layer of its own so that a host that built 1.41
# reuses the layers above.
# - Without the recommended packages, the Perl modules the portal and its command line load are named
#   one by one; the two `perl -M` lines fail the build if one is missing.
# - The packages enable Apache modules, a configuration, two units and two timers: they are disabled
#   again, and the build fails if anything enabled differs from before (the other labs of this image
#   start with the Apache they expect).
# - The configuration keeps the example one of Debian (lmConf-1.json: the accounts of the "Demo" back end).
RUN set -e; \
    enabled() { ls -A /etc/apache2/mods-enabled /etc/apache2/sites-enabled /etc/apache2/conf-enabled \
                      /etc/nginx/conf.d /etc/cron.d /etc/cron.daily; \
                find /etc/systemd/system -type l | sort; }; \
    enabled > /tmp/enabled.before; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        liblemonldap-ng-portal-perl \
        liblemonldap-ng-manager-perl \
        libapache2-mod-fcgid \
        libcrypt-jwt-perl \
        libemail-sender-perl \
        libfcgi-perl \
        libfcgi-procmanager-perl \
        libgd-securityimage-perl \
        libimage-magick-perl \
        libio-socket-timeout-perl \
        libio-string-perl \
        liblasso-perl \
        liblwp-protocol-https-perl \
        libmime-tools-perl \
        libnet-ldap-perl \
        libstring-random-perl \
        libxml-libxml-perl \
        libapache2-mod-auth-openidc \
        libapache2-mod-auth-mellon \
        jose \
        python3-jwcrypto \
        ldap-utils; \
    a2dismod -q auth_openidc auth_mellon fcgid; \
    a2disconf -q auth_openidc; \
    for part in portal handler; do \
        systemctl disable liblemonldap-ng-$part-perl.service liblemonldap-ng-$part-perl.timer >/dev/null 2>&1; \
        rm -f /etc/cron.d/liblemonldap-ng-$part-perl; \
    done; \
    apt-get clean; \
    enabled > /tmp/enabled.after; \
    diff /tmp/enabled.before /tmp/enabled.after; \
    perl -MLemonldap::NG::Manager::Conf -MLemonldap::NG::Portal::Main -MLemonldap::NG::Portal::Auth::LDAP \
         -MLemonldap::NG::Portal::UserDB::LDAP -MLemonldap::NG::Portal::Issuer::OpenIDConnect -e 1; \
    perl -MLemonldap::NG::Portal::Issuer::SAML -MLemonldap::NG::Portal::Captcha::SecurityImage \
         -MPlack::Handler::FCGI -MFCGI::ProcManager -e 1; \
    python3 -c 'import jwcrypto.jwt'; \
    jose --help >/dev/null 2>&1 || test -x /usr/bin/jose; \
    test -x /usr/sbin/mellon_create_metadata; \
    rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*

# Since 1.53 (the PostgreSQL lab, lab/sre/_DRAFT_misc/postgresql.py): the PostgreSQL 17 server and client
# (with pgbench and the contrib extensions), PgBouncer, Patroni and the etcd server it keeps its state in,
# in a layer of its own so that a host that built 1.51 reuses the layers above.
# - No cluster is made at the installation (create_main_cluster, read by the package once): the states of the
#   lab make theirs, and a data directory made here would have one system identifier for every machine.
# - The units are disabled again (postgresql.service too, although it starts nothing without a cluster), and
#   the build fails if anything enabled differs from before (the other labs of this image start as they did).
# - python3-etcd is named: Patroni accepts any one of the clients of its stores, and its etcd3 driver needs it.
RUN set -e; \
    enabled() { find /etc/systemd/system -type l | sort; ls -A /etc/cron.d /etc/cron.daily; }; \
    enabled > /tmp/enabled.before; \
    printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; \
    mkdir -p /etc/postgresql-common/createcluster.d; \
    echo 'create_main_cluster = false' >/etc/postgresql-common/createcluster.d/image.conf; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        postgresql-17 \
        pgbouncer \
        patroni \
        python3-etcd \
        etcd-server; \
    rm -f /usr/sbin/policy-rc.d /etc/postgresql-common/createcluster.d/image.conf; \
    systemctl disable postgresql.service pgbouncer.service patroni.service etcd.service >/dev/null 2>&1; \
    apt-get clean; \
    enabled > /tmp/enabled.after; \
    diff /tmp/enabled.before /tmp/enabled.after; \
    test -z "$(pg_lsclusters -h)"; \
    /usr/lib/postgresql/17/bin/postgres --version | grep -q ' 17\.'; \
    test -f /usr/share/postgresql/17/extension/btree_gist.control; \
    test -f /usr/share/postgresql/17/extension/pg_stat_statements.control; \
    command -v psql pgbench pgbouncer patroni patronictl pg_createconfig_patroni etcd >/dev/null; \
    python3 -c 'import patroni.dcs.etcd3, psycopg2'; \
    rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*

# Since 1.54 (the cluster lab, lab/sre/_DRAFT_misc/ha-cluster.py): Corosync, Pacemaker with its command-line
# tools and pcs, the resource agents, the Redfish fencing agent, the quorum device and its server, in a layer
# of its own (about 80 MB more).
# - The units are disabled again and the build fails if anything enabled differs from before (the other labs
#   of this image start as they did).
# - No cluster and no secret of the build host: the example corosync.conf goes (pcs refuses a machine that has
#   one), so do the keys the packages drew. The states of the lab make those a given machine needs.
# - ha-node.service, which Corosync and Pacemaker ask for: /dev/shm is made larger (the 64 MB of a container
#   are full after a few clients of Corosync; a rootless container may not change its mount, and gets another
#   one over it), and /proc/sysrq-trigger becomes /dev/null. A cluster node that
#   panics writes there to reboot itself, and in a privileged container that reboots THE HOST.
# - Corosync without real time priority nor locked memory: the lab machines share the processors of the host.
# - ha-knet-fallback: in a rootless container (the Podman engine) the transport knet may not force the size of its
#   buffers and Corosync refuses to start, unless corosync.conf allows it to go on. pcs has no option for that line.
# - One worker for pcsd (one per processor by default, about 40 MB each).
RUN set -e; \
    enabled() { find /etc/systemd/system -type l | sort; ls -A /etc/cron.d /etc/cron.daily; }; \
    enabled > /tmp/enabled.before; \
    printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        pacemaker \
        pacemaker-cli-utils \
        corosync \
        corosync-qdevice \
        corosync-qnetd \
        pcs \
        resource-agents \
        fence-agents-common \
        fence-agents-redfish; \
    rm -f /usr/sbin/policy-rc.d; \
    systemctl disable pacemaker.service corosync.service corosync-qdevice.service corosync-qnetd.service \
        pcsd.service pcsd-ruby.service logd.service >/dev/null 2>&1; \
    apt-get clean; \
    enabled > /tmp/enabled.after; \
    diff /tmp/enabled.before /tmp/enabled.after; \
    rm -rf /etc/corosync/corosync.conf /etc/corosync/authkey /etc/pacemaker/authkey /etc/corosync/qnetd/nssdb \
        /var/lib/pacemaker/cib/* /var/lib/corosync/* /var/lib/pcsd/* /var/log/pacemaker/* /var/log/corosync/*; \
    printf '%s\n' '#!/bin/sh' \
        '# Run before Corosync and Pacemaker: see images/web13/Dockerfile.' \
        'mount -o remount,size=256m /dev/shm 2>/dev/null || mount -t tmpfs -o size=256m,mode=1777 tmpfs /dev/shm || exit 1' \
        'grep -q " /proc/sysrq-trigger " /proc/self/mountinfo && exit 0' \
        'mount --bind /dev/null /proc/sysrq-trigger' > /usr/local/sbin/ha-node-setup; \
    printf '%s\n' '#!/bin/sh' \
        '# Run before Corosync: see images/web13/Dockerfile. Nothing to do when root is the root of the host.' \
        'conf=/etc/corosync/corosync.conf' \
        'awk "\$1 == 0 && \$2 != 0 {rootless = 1} END {exit !rootless}" /proc/self/uid_map || exit 0' \
        'test -f $conf || exit 0' \
        'grep -Eq "^ *(transport: *udp|allow_knet_handle_fallback)" $conf && exit 0' \
        'printf "\n# Added by the lab machine, which may not enlarge its network buffers itself.\n" >> $conf' \
        'printf "system {\n    allow_knet_handle_fallback: yes\n}\n" >> $conf' \
        > /usr/local/sbin/ha-knet-fallback; \
    chmod 755 /usr/local/sbin/ha-node-setup /usr/local/sbin/ha-knet-fallback; \
    printf '%s\n' '[Unit]' 'Description=Room in /dev/shm and no reboot of the host for a cluster node' \
        '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' 'ExecStart=/usr/local/sbin/ha-node-setup' \
        > /etc/systemd/system/ha-node.service; \
    mkdir -p /etc/systemd/system/corosync.service.d /etc/systemd/system/pacemaker.service.d; \
    printf '%s\n' '[Unit]' 'Requires=ha-node.service' 'After=ha-node.service' \
        > /etc/systemd/system/pacemaker.service.d/lab.conf; \
    printf '%s\n' '[Unit]' 'Requires=ha-node.service' 'After=ha-node.service' \
        '[Service]' 'CapabilityBoundingSet=~CAP_SYS_NICE CAP_SYS_RESOURCE CAP_IPC_LOCK' 'LimitMEMLOCK=64K' \
        'ExecStartPre=/usr/local/sbin/ha-knet-fallback' \
        > /etc/systemd/system/corosync.service.d/lab.conf; \
    sed -i '/^#* *PCSD_WORKER_COUNT=/d' /etc/default/pcsd; \
    echo 'PCSD_WORKER_COUNT=1' >> /etc/default/pcsd; \
    pacemakerd --version | grep -q '^Pacemaker 3\.0'; \
    corosync -v | grep -q "version '3\.1"; \
    test -x /usr/lib/ocf/resource.d/heartbeat/IPaddr2; \
    test -x /usr/lib/ocf/resource.d/heartbeat/mariadb; \
    fence_redfish -o metadata >/dev/null; \
    command -v pcs crm_mon crm_simulate cibadmin corosync-quorumtool corosync-qdevice corosync-qnetd \
        corosync-qnetd-certutil >/dev/null; \
    rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*

# Since 1.40: the pool of the S103 server project (the first stage above), served by its `mirror`
# machine; nothing of it is installed here.
COPY --from=s103-pool /pool/ /srv/sre-debian/pool/

WORKDIR /

VOLUME /hosthome
VOLUME /shared
