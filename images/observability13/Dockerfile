ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval
FROM ${NAMESPACE}/monitoring13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"

#
# Observability image (the lab lab/sre/_DRAFT_misc/observability.py: logs, dashboards, SLOs and traces), on top of
# monitoring13, whose Debian packages it uses as they are: Prometheus, Alertmanager, promtool and amtool for the
# recording and alerting rules.  It adds the tools Debian 13 does not package, from their upstream releases,
# pinned by version and SHA-256 (the digests GitHub publishes for the release assets):
#
#   - Grafana OSS (the upstream .deb: /usr/share/grafana, /etc/grafana, the unit grafana-server);
#   - Loki (the upstream .deb: /usr/bin/loki, /etc/loki/config.yml, the unit loki);
#   - Grafana Alloy, the log and telemetry agent (the upstream .deb: /etc/alloy/config.alloy, /etc/default/alloy,
#     the unit alloy; its account is in the groups adm and systemd-journal);
#   - the OpenTelemetry Collector, core distribution "otelcol" (the upstream .deb: /etc/otelcol/config.yaml,
#     /etc/otelcol/otelcol.conf, the unit otelcol);
#   - Jaeger v2 (the upstream tarball: /usr/local/bin/jaeger, with an account, a unit and a configuration of
#     ours: jaeger.service, /etc/jaeger/config.yaml = jaeger.yaml).
#
# About 1.7 GB above monitoring13, most of it Grafana (its server alone is a 481 MB binary) and Alloy (441 MB).
# Left out to keep it there: logcli (131 MB; the lab queries Loki through its HTTP API and Grafana), the data
# source plugins of Grafana the lab does not use (prometheus, loki and jaeger are kept, with the panel canvas),
# the copy of the bundled plugins the package keeps under /usr/share/grafana/data (its postinst copies them to
# /var/lib/grafana/plugins-bundled, which Grafana reads: 616 MB twice), and the source maps of Grafana's web
# interface (180 MB).
#
# Like monitoring13, no service starts by itself when the entrypoint is /sbin/init (the lab's states or the
# students start them; the postinst of Loki and of otelcol enable their units: the links are removed).  Grafana is
# set up for machines without Internet access, in /etc/grafana/grafana.ini: no usage report, no check for updates
# of Grafana or of its plugins, no plugin installed or updated at start, no news feed, no Gravatar images.
#
# Without access to GitHub, the files dropped in cache/ are used (see cache/README).
#
#   _machine_specs = {
#        'obs': {"privileged": True,
#                "entrypoint": "/sbin/init",
#                "image": sre_docker_image("observability13")},
#       .....
#   }
#

ENV SRE_VERSION="sre/observability13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"

ARG DEBIAN_FRONTEND="noninteractive"

ARG GRAFANA_VERSION=13.4.0
ARG GRAFANA_BUILD=47910217634
ARG GRAFANA_SHA256_AMD64=9166bed5a2579e2f03d21b346b39aca4a5ea9ff622427f47f2442b6d751d887d
ARG GRAFANA_SHA256_ARM64=eb8eacf885c2a1748b6756631f7a5c40b28e1907f06ca768e762a35026fcdaae
ARG LOKI_VERSION=3.7.11
ARG LOKI_SHA256_AMD64=c7800fe406675de252c5673b0813f67577d8498aa3806fd14a4536a11be52212
ARG LOKI_SHA256_ARM64=38a99e019933e61577ab231c16d4217cbe8bfd477e048083fed48d86bab47b02
ARG ALLOY_VERSION=1.23.0
ARG ALLOY_SHA256_AMD64=92717fb82d7a0685cd37dc3e7217b00562e003d0ef17390d21bb952ec382e1cc
ARG ALLOY_SHA256_ARM64=b6aa4f8fbf5b453b20a23c46ff47835bdc88c102e3aae8589d7a42d6be8e5d07
ARG OTELCOL_VERSION=0.167.0
ARG OTELCOL_SHA256_AMD64=7b55012fa2db37cfa8fd2fbae732876b8b8fac03f2b7884921e417e9b7bea5dd
ARG OTELCOL_SHA256_ARM64=b45327be4a5507d29ecfdb15da79bac68c49c7b18f72ff5bd64a961d31cfcd6e
ARG JAEGER_VERSION=2.23.0
ARG JAEGER_SHA256_AMD64=4b7bd152ed31d2205e4e73b873d289c61cd3fabaecc86443070143448d40b753
ARG JAEGER_SHA256_ARM64=cae0446021462a6da5e1dc2663d047450cb5974e4e398886d2adcaca05d26ab7
# the bundled plugins of Grafana kept: the data sources of the lab, and canvas, a panel Grafana 13 wants (it logs
# an error at start without it)
ARG GRAFANA_PLUGINS_KEPT="prometheus loki jaeger canvas"

# The packages, each taken from cache/ when it is there, else downloaded, then checked; what is left out is
# removed in the same step, and so are the apt lists and caches (a later step would leave them in this layer).
RUN --mount=type=bind,source=cache,target=/cache \
    set -e; arch=$(dpkg --print-architecture); \
    case "$arch" in \
        amd64) grafana_sum=$GRAFANA_SHA256_AMD64; loki_sum=$LOKI_SHA256_AMD64; alloy_sum=$ALLOY_SHA256_AMD64; \
               otelcol_sum=$OTELCOL_SHA256_AMD64; jaeger_sum=$JAEGER_SHA256_AMD64 ;; \
        arm64) grafana_sum=$GRAFANA_SHA256_ARM64; loki_sum=$LOKI_SHA256_ARM64; alloy_sum=$ALLOY_SHA256_ARM64; \
               otelcol_sum=$OTELCOL_SHA256_ARM64; jaeger_sum=$JAEGER_SHA256_ARM64 ;; \
        *) echo "no observability tools for $arch" >&2; exit 1 ;; \
    esac; \
    mkdir -p /tmp/obs; cd /tmp/obs; \
    fetch() { \
        if [ -s "/cache/$1" ]; then cp "/cache/$1" "$1"; else curl -fsSL -o "$1" "$2/$1"; fi; \
        echo "$3  $1" | sha256sum -c -; \
    }; \
    gh=https://github.com; \
    fetch grafana_${GRAFANA_VERSION}_${GRAFANA_BUILD}_linux_${arch}.deb \
        $gh/grafana/grafana/releases/download/v${GRAFANA_VERSION} $grafana_sum; \
    fetch loki_${LOKI_VERSION}_${arch}.deb $gh/grafana/loki/releases/download/v${LOKI_VERSION} $loki_sum; \
    fetch alloy-${ALLOY_VERSION}-1.${arch}.deb $gh/grafana/alloy/releases/download/v${ALLOY_VERSION} $alloy_sum; \
    fetch otelcol_${OTELCOL_VERSION}_linux_${arch}.deb \
        $gh/open-telemetry/opentelemetry-collector-releases/releases/download/v${OTELCOL_VERSION} $otelcol_sum; \
    fetch jaeger-${JAEGER_VERSION}-linux-${arch}.tar.gz \
        $gh/jaegertracing/jaeger/releases/download/v${JAEGER_VERSION} $jaeger_sum; \
    apt-get update; \
    apt-get install -y ./grafana_*.deb ./loki_*.deb ./alloy-*.deb ./otelcol_*.deb; \
    tar -xzf jaeger-${JAEGER_VERSION}-linux-${arch}.tar.gz; \
    install -m 0755 "$(find /tmp/obs -type f -name jaeger -perm -u+x | head -1)" /usr/local/bin/jaeger; \
    cd /; rm -rf /tmp/obs; \
    rm -rf /usr/share/grafana/data/plugins-bundled; \
    for plugin in /var/lib/grafana/plugins-bundled/*; do \
        case " $GRAFANA_PLUGINS_KEPT " in *" $(basename "$plugin") "*) ;; *) rm -rf "$plugin" ;; esac; \
    done; \
    for plugin in $GRAFANA_PLUGINS_KEPT; do test -f /var/lib/grafana/plugins-bundled/$plugin/plugin.json; done; \
    find /usr/share/grafana/public -name '*.map' -type f -delete; \
    apt-get clean; rm -rf /var/lib/apt/lists/* /var/tmp/*

# Grafana without Internet access: the settings uncommented in grafana.ini, each checked.
RUN ini=/etc/grafana/grafana.ini \
 && sed -i -E \
        -e 's/^;[[:space:]]*reporting_enabled = true$/reporting_enabled = false/' \
        -e 's/^;[[:space:]]*check_for_updates = true$/check_for_updates = false/' \
        -e 's/^;[[:space:]]*check_for_plugin_updates = true$/check_for_plugin_updates = false/' \
        -e 's/^;[[:space:]]*news_feed_enabled = true$/news_feed_enabled = false/' \
        -e 's/^;[[:space:]]*preinstall_disabled = false$/preinstall_disabled = true/' \
        -e 's/^;[[:space:]]*preinstall_auto_update = true$/preinstall_auto_update = false/' \
        -e 's/^;[[:space:]]*disable_gravatar = false$/disable_gravatar = true/' \
        "$ini" \
 && for line in "reporting_enabled = false" "check_for_updates = false" "check_for_plugin_updates = false" \
                "news_feed_enabled = false" "preinstall_disabled = true" "disable_gravatar = true"; do \
        grep -qx "$line" "$ini" || { echo "grafana.ini: $line not set" >&2; exit 1; }; \
    done

# Jaeger: its account, configuration and unit.
COPY jaeger.yaml /etc/jaeger/config.yaml
COPY jaeger.service /lib/systemd/system/jaeger.service
RUN useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin jaeger \
 && chmod 0644 /etc/jaeger/config.yaml /lib/systemd/system/jaeger.service \
 && /usr/local/bin/jaeger validate --config=file:/etc/jaeger/config.yaml >/dev/null 2>&1

# No service starts by itself (see the header), and enable / disable still work on each; then the versions.
RUN rm -f /etc/systemd/system/multi-user.target.wants/loki.service \
    /etc/systemd/system/multi-user.target.wants/otelcol.service \
    /etc/systemd/system/multi-user.target.wants/alloy.service \
    /etc/systemd/system/multi-user.target.wants/grafana-server.service \
 && for unit in loki otelcol alloy grafana-server jaeger; do \
        systemctl enable $unit >/dev/null 2>&1 && systemctl disable $unit >/dev/null 2>&1 \
            || { echo "systemctl enable / disable $unit failed" >&2; exit 1; }; \
    done \
 && ! ls /etc/systemd/system/multi-user.target.wants/ | grep -E '^(loki|otelcol|alloy|grafana-server|jaeger)\.service$' \
 && /usr/share/grafana/bin/grafana server -v | grep -q "Version ${GRAFANA_VERSION}" \
 && loki -version | grep -q "version ${LOKI_VERSION}" \
 && alloy --version | grep -q "v${ALLOY_VERSION}" \
 && otelcol --version | grep -q "${OTELCOL_VERSION}" \
 && /usr/local/bin/jaeger version 2>&1 | grep -q "v${JAEGER_VERSION}"

WORKDIR /

VOLUME /hosthome
VOLUME /shared
