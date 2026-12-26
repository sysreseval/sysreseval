ARG VERSION=latest
# version of the parent image: its own when it has one (images/Makefile), else the same as this image
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval
FROM ${NAMESPACE}/init13:${PARENT_VERSION}
ARG VERSION
LABEL org.opencontainers.image.authors="SysResEval"

#
# Active Directory image (the lab lab/sre/_DRAFT_misc/samba-ad.py): a domain controller, and what a
# Linux machine needs to become a member of the domain.  Debian 13's packages, about 120 MB on top
# of init13:
#
#   - samba-ad-dc + samba-ad-provision (the domain controller of Samba 4.22: LDAP, Kerberos, DNS, the
#     schema and the templates `samba-tool domain provision` needs), ldb-tools;
#   - samba + winbind + libnss-winbind + libpam-winbind (a file server that is a member);
#   - sssd-ad + sssd-tools + realmd + adcli (a Linux workstation that is a member);
#   - krb5-user, smbclient, ldap-utils + libsasl2-modules-gssapi-mit (the clients, with a ticket);
#   - libapache2-mod-auth-gssapi (a web page opened with a ticket);
#   - faketime (a command that runs with another clock), python3-setproctitle (samba-tool hides the
#     password given on its command line).
#
# A machine that runs any of these services needs systemd, and a domain controller also needs to
# write the security.NTACL attributes of sysvol, which the root of a rootless container may not do:
#
#   _machine_specs = {
#        'dc1': {"privileged": True,
#                "entrypoint": "/sbin/init",
#                "image": sre_docker_image("ad13")},
#       .....
#   }
#

ENV SRE_VERSION="sre/ad13:${VERSION}"
RUN echo "${SRE_VERSION}" >/etc/sre_version
LABEL version="${SRE_VERSION}"

ARG DEBIAN_FRONTEND="noninteractive"

# krb5-config writes /etc/krb5.conf from its answers: a neutral realm (the students write theirs).
RUN echo "krb5-config krb5-config/default_realm string EXAMPLE.ORG" | debconf-set-selections \
 && echo "krb5-config krb5-config/add_servers_realm string EXAMPLE.ORG" | debconf-set-selections \
 && echo "krb5-config krb5-config/add_servers boolean false" | debconf-set-selections \
 && echo "krb5-config krb5-config/read_conf boolean true" | debconf-set-selections

# The packages write sss and winbind, both, into nsswitch.conf and PAM: that is undone in the same
# step, the lab gives each machine the one it uses.  The apt lists and caches are removed in the
# same step too (a later step would leave them in this layer).
RUN cp -a /etc/nsswitch.conf /root/nsswitch.conf.before \
 && apt-get update && apt-get install -y --no-install-recommends \
    samba \
    samba-ad-dc \
    samba-ad-provision \
    samba-vfs-modules \
    smbclient \
    ldb-tools \
    winbind \
    libnss-winbind \
    libpam-winbind \
    sssd-ad \
    sssd-tools \
    libnss-sss \
    libpam-sss \
    realmd \
    adcli \
    krb5-user \
    ldap-utils \
    libsasl2-modules-gssapi-mit \
    libapache2-mod-auth-gssapi \
    python3-setproctitle \
    faketime \
    attr \
    acl \
 && apt-get clean \
 && rm -rf /tmp/* /var/lib/apt/lists/* /var/tmp/* \
 && pam-auth-update --package --remove winbind sss pwquality \
 && mv /root/nsswitch.conf.before /etc/nsswitch.conf \
 && ! grep -rlE 'pam_(sss|winbind|pwquality)' /etc/pam.d/common-* \
 && ! grep -E 'sss|winbind' /etc/nsswitch.conf

# mod_auth_gssapi is enabled at installation: the students enable it.
RUN a2dismod -f auth_gssapi

# realmd looks for the packages of a client before it joins.  Its Debian configuration gives no file
# for libnss-sss and libpam-sss, so it asks PackageKit, which a server without a desktop does not
# have, and `realm join` stops with "Necessary packages are not installed".  With a file for each of
# them it finds everything by itself.
RUN nss=$(dpkg -L libnss-sss | grep 'libnss_sss\.so') && pam=$(dpkg -L libpam-sss | grep '/pam_sss\.so$') \
 && test -e "$nss" && test -e "$pam" \
 && printf '[sssd-packages]\nlibnss-sss = %s\nlibpam-sss = %s\n' "$nss" "$pam" > /etc/realmd.conf

# Like the init13 image: no service starts by itself when the entrypoint is /sbin/init (the labs'
# states or the students start the daemons).  Only the systemd links go: the /etc/rc*.d links of
# the SysV scripts these packages also ship start nothing under systemd (the native units win),
# but `systemctl enable` hands them to update-rc.d, which aborts ("no runlevel symlinks to modify")
# when they are missing.  The build checks that enable (then disable) works on each of them.
RUN rm -f /etc/systemd/system/multi-user.target.wants/smbd.service \
    /etc/systemd/system/multi-user.target.wants/nmbd.service \
    /etc/systemd/system/multi-user.target.wants/winbind.service \
    /etc/systemd/system/multi-user.target.wants/samba-ad-dc.service \
    /etc/systemd/system/multi-user.target.wants/sssd.service \
    /etc/systemd/system/smb.service \
    /etc/systemd/system/nmb.service \
    /etc/systemd/system/samba.service \
 && rm -rf /etc/systemd/system/sssd.service.wants \
 && for unit in smbd nmbd winbind samba-ad-dc sssd; do \
        systemctl enable $unit >/dev/null 2>&1 && systemctl disable $unit >/dev/null 2>&1 || exit 1; \
    done \
 && test -z "$(ls /etc/systemd/system/*.wants/ | grep -E 'smb|nmb|winbind|samba|sssd')"
