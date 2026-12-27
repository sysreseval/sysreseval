ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval
FROM ${NAMESPACE}/init13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"

#
# Supervision image (the SNMP, Nagios, Prometheus, central logs and NetFlow labs): Net-SNMP (agent,
# trap daemon, tools, MIB files), Nagios 4 with its Apache interface, the monitoring plugins and
# NRPE, Prometheus with its node / blackbox / SNMP exporters and Alertmanager, the TLS driver of
# rsyslog, softflowd and nfdump, on top of the init13 image so that the daemons run under a genuine
# systemd (systemctl restart, journalctl).  Since 1.37, the telemetry of the MQTT lab: the
# Mosquitto broker and clients, paho-mqtt and the libcoap tools.  Since 1.52, RabbitMQ and pika (the
# RabbitMQ lab).  The configuration files are those
# of the Debian packages: the students start from them.  Declare the machines like the init ones:
#
#   _machine_specs = {
#        'monitor': {"privileged": True,
#                    "entrypoint": "/sbin/init",
#                    "image": sre_docker_image("monitoring13")},
#       .....
#   }
#
# A machine may use the image without /sbin/init (a router whose agent a state starts directly, a
# hidden probe using the tools).
#

ENV SRE_VERSION="sre/monitoring13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"

ARG DEBIAN_FRONTEND="noninteractive"

# The blackbox exporter sends its ICMP probes as the unprivileged user prometheus: the package
# gives the binary cap_net_raw when asked to.
RUN echo "prometheus-blackbox-exporter prometheus-blackbox-exporter/want_cap_net_raw boolean true" | debconf-set-selections

# prometheus-node-exporter-collectors (a Recommends of the node exporter) is left out: its timers
# run apt / SMART / IPMI / NVMe collectors that mean nothing in a container, and it pulls
# smartmontools, ipmitool and nvme-cli.  The apt lists and caches are removed in the same step (a
# later step would leave them in this layer).
RUN apt-get update && apt-get install -y \
    snmp \
    snmpd \
    snmptrapd \
    nagios4 \
    monitoring-plugins \
    nagios-nrpe-server \
    nagios-nrpe-plugin \
    prometheus \
    prometheus-node-exporter \
    prometheus-node-exporter-collectors- \
    prometheus-alertmanager \
    prometheus-blackbox-exporter \
    prometheus-snmp-exporter \
    rsyslog-gnutls \
    softflowd \
    nfdump \
    stress-ng \
 && apt-get clean \
 && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*

# MIB files.  Debian ships none of the standard ones (IF-MIB, SNMPv2-MIB, HOST-RESOURCES-MIB...:
# licence of the RFC texts), so the tools would only print numeric OIDs; its snmp-mibs-downloader
# is in non-free, and its installation still fetches files from the Internet (it extracts the RFC
# MIBs from texts it ships, then reports a failed download on a host without Internet access).
# They are taken from the mibs/ directory of the Net-SNMP source archive, at the version of the
# Debian package, checked against its SHA-256 (the files Debian already installed are kept).
# Then "mibs :" (no MIB loaded) is commented out in snmp.conf, and the build fails if a standard
# name does not translate.
ARG NETSNMP_VERSION=5.9.4
ARG NETSNMP_SOURCE_URL=https://downloads.sourceforge.net/project/net-snmp/net-snmp/${NETSNMP_VERSION}/net-snmp-${NETSNMP_VERSION}.tar.gz
ARG NETSNMP_SOURCE_SHA256=8b4de01391e74e3c7014beb43961a2d6d6fa03acc34280b9585f4930745b0544
RUN curl -fsSL "${NETSNMP_SOURCE_URL}" -o /tmp/net-snmp.tar.gz \
 && echo "${NETSNMP_SOURCE_SHA256}  /tmp/net-snmp.tar.gz" | sha256sum -c - \
 && mkdir -p /usr/share/snmp/mibs \
 && tar -xzf /tmp/net-snmp.tar.gz -C /usr/share/snmp/mibs --strip-components=2 --skip-old-files \
        --no-same-owner --wildcards "net-snmp-${NETSNMP_VERSION}/mibs/*.txt" \
 && rm -f /tmp/net-snmp.tar.gz \
 && sed -i 's/^mibs :/# mibs :/' /etc/snmp/snmp.conf \
 && test "$(snmptranslate -On SNMPv2-MIB::sysName.0)" = ".1.3.6.1.2.1.1.5.0" \
 && test "$(snmptranslate -On IF-MIB::ifHCInOctets)" = ".1.3.6.1.2.1.31.1.1.1.6"

# Like the init13 image: no service starts by itself when the entrypoint is /sbin/init (the labs'
# states or the students start the daemons).  Only the systemd links go: the /etc/rc*.d links of
# the SysV scripts these packages also ship start nothing under systemd (the native units win),
# but `systemctl enable` hands them to update-rc.d, which aborts ("no runlevel symlinks to modify")
# when they are missing.  The build checks that enable (then disable) still works on one of them.
RUN rm -f /etc/systemd/system/multi-user.target.wants/snmpd.service \
    /etc/systemd/system/multi-user.target.wants/snmptrapd.service \
    /etc/systemd/system/sockets.target.wants/snmptrapd.socket \
    /etc/systemd/system/multi-user.target.wants/nagios4.service \
    /etc/systemd/system/multi-user.target.wants/nagios-nrpe-server.service \
    /etc/systemd/system/multi-user.target.wants/prometheus.service \
    /etc/systemd/system/multi-user.target.wants/prometheus-node-exporter.service \
    /etc/systemd/system/multi-user.target.wants/prometheus-alertmanager.service \
    /etc/systemd/system/multi-user.target.wants/prometheus-blackbox-exporter.service \
    /etc/systemd/system/multi-user.target.wants/prometheus-snmp-exporter.service \
    /etc/systemd/system/multi-user.target.wants/softflowd.service \
    /etc/systemd/system/multi-user.target.wants/nfdump.service \
 && systemctl enable prometheus-node-exporter >/dev/null 2>&1 \
 && systemctl disable prometheus-node-exporter >/dev/null 2>&1

# MQTT and CoAP (the MQTT lab, lab/sre/_DRAFT_misc/mqtt.py; added in 1.37): the Mosquitto 2.0 broker
# and its clients (mosquitto_pub / _sub / _rr, mosquitto_passwd), python3-paho-mqtt (the lab's
# simulated devices and the grader's probe, lib/mqtt_probe.py) and the libcoap 4.3 tools.  A layer
# of its own after the others, so that a build on a host that built 1.36 reuses the layers above
# (about 3 MB more).  Like the other daemons, mosquitto does not start by itself (its systemd link
# goes, the /etc/rc*.d ones stay: see above).  libcoap3-bin only ships suffixed programs
# (coap-client-openssl, -gnutls, -notls...): coap-client, coap-server and coap-rd are linked to the
# OpenSSL builds when Debian's alternatives do not provide them.
RUN apt-get update && apt-get install -y \
    mosquitto \
    mosquitto-clients \
    python3-paho-mqtt \
    libcoap3-bin \
 && apt-get clean \
 && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/* \
 && rm -f /etc/systemd/system/multi-user.target.wants/mosquitto.service \
 && for tool in client server rd; do \
        command -v coap-$tool >/dev/null || ln -s /usr/bin/coap-$tool-openssl /usr/local/bin/coap-$tool; \
    done \
 && systemctl enable mosquitto >/dev/null 2>&1 \
 && systemctl disable mosquitto >/dev/null 2>&1 \
 && mosquitto -h | head -1 | grep -q "mosquitto version 2\." \
 && command -v mosquitto_rr >/dev/null \
 && python3 -c "import paho.mqtt.client" \
 && coap-client -h 2>&1 | grep -qi "coap-client"

# RabbitMQ (the RabbitMQ lab, lab/sre/_DRAFT_misc/rabbitmq.py; added in 1.52): Debian's rabbitmq-server 4.0
# with Erlang 27, python3-pika (the students' programs, the lab's applications and the grader's probe,
# lib/rabbitmq_probe.py) and amqp-tools.  A layer of its own after the others (about 65 MB more).
# - Nothing starts by itself: the unit of the broker and the socket of epmd, the port mapper of Erlang
#   (rabbitmq-server.service asks for it when it starts), are disabled again, and the build fails if
#   anything enabled differs from before (the other labs of this image start as they did).
# - No Erlang cookie: the package draws one when it is installed, so all the machines made from this image
#   would share it, and with the cookie of a broker one administers it from anywhere.  The states of a lab
#   write one per broker.  Without the file, Erlang draws a weaker one at the first start.
# - No database of the build host either (its node name is not the one of the machine).
RUN set -e; \
    enabled() { find /etc/systemd/system -type l | sort; ls -A /etc/cron.d /etc/cron.daily; }; \
    enabled > /tmp/enabled.before; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        rabbitmq-server \
        python3-pika \
        amqp-tools; \
    systemctl disable rabbitmq-server.service epmd.socket epmd.service >/dev/null 2>&1; \
    apt-get clean; \
    enabled > /tmp/enabled.after; \
    diff /tmp/enabled.before /tmp/enabled.after; \
    rm -rf /var/lib/rabbitmq/.erlang.cookie /var/lib/rabbitmq/mnesia/* /var/log/rabbitmq/*; \
    python3 -c "import pika"; \
    command -v rabbitmqctl rabbitmqadmin rabbitmq-plugins rabbitmq-queues amqp-publish >/dev/null; \
    dpkg-query -W -f '${Version}\n' rabbitmq-server | grep -q '^4\.0\.'; \
    rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/*

WORKDIR /

VOLUME /hosthome
VOLUME /shared
