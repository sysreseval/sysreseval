#!/bin/bash
# The packages of a domain, as the labs want them: run twice by the build of ad13 (Dockerfile), for the machines and for the
# guest they run, so that both have the same.  It changes PAM and nsswitch.conf: nowhere but in the build of an image.
#
# usage: SRE_IMAGE_BUILD=1 domain.sh [PACKAGE]...      (more packages for the same installation)
#
#   - samba-ad-dc + samba-ad-provision (the domain controller of Samba 4.22: LDAP, Kerberos, DNS, the schema and the templates
#     `samba-tool domain provision` needs), ldb-tools;
#   - samba + winbind + libnss-winbind + libpam-winbind (a file server that is a member);
#   - sssd-ad + sssd-tools + realmd + adcli (a Linux workstation that is a member);
#   - krb5-user, smbclient, ldap-utils + libsasl2-modules-gssapi-mit (the clients, with a ticket);
#   - faketime (a command that runs with another clock), python3-setproctitle (samba-tool hides the password given on its
#     command line), attr and acl (what a sysvol and a share hold).
set -euo pipefail
if [ "${SRE_IMAGE_BUILD:-}" != 1 ]; then
    echo "domain.sh: for the build of an image only (images/ad13/Dockerfile)" >&2
    exit 1
fi
export DEBIAN_FRONTEND=noninteractive

# krb5-config writes /etc/krb5.conf from its answers: a neutral realm (the students write theirs).
debconf-set-selections <<'END'
krb5-config krb5-config/default_realm string EXAMPLE.ORG
krb5-config krb5-config/add_servers_realm string EXAMPLE.ORG
krb5-config krb5-config/add_servers boolean false
krb5-config krb5-config/read_conf boolean true
END

cp -a /etc/nsswitch.conf /root/nsswitch.conf.before
apt-get update
apt-get install -y --no-install-recommends \
    samba samba-ad-dc samba-ad-provision samba-vfs-modules smbclient ldb-tools \
    winbind libnss-winbind libpam-winbind \
    sssd-ad sssd-tools libnss-sss libpam-sss realmd adcli \
    krb5-user ldap-utils libsasl2-modules-gssapi-mit \
    python3-setproctitle faketime attr acl "$@"

# The packages write sss and winbind, both, into nsswitch.conf and PAM: undone, the lab gives each machine the one it uses.
pam-auth-update --package --remove winbind sss pwquality
mv /root/nsswitch.conf.before /etc/nsswitch.conf
if grep -lE 'pam_(sss|winbind|pwquality)' /etc/pam.d/common-*; then echo "domain.sh: PAM still names them" >&2; exit 1; fi
if grep -E 'sss|winbind' /etc/nsswitch.conf; then echo "domain.sh: nsswitch.conf still names them" >&2; exit 1; fi

# realmd looks for the packages of a client before it joins.  Its Debian configuration gives no file for libnss-sss and
# libpam-sss, so it asks PackageKit, which a server without a desktop does not have, and `realm join` stops with "Necessary
# packages are not installed".  With a file for each of them it finds everything by itself.
nss=$(dpkg -L libnss-sss | grep 'libnss_sss\.so')
pam=$(dpkg -L libpam-sss | grep '/pam_sss\.so$')
test -e "$nss"
test -e "$pam"
printf '[sssd-packages]\nlibnss-sss = %s\nlibpam-sss = %s\n' "$nss" "$pam" > /etc/realmd.conf

# No service starts by itself (the states of the lab or the students start the daemons).  Only the systemd links go: the
# /etc/rc*.d links of the SysV scripts these packages also ship start nothing under systemd (the native units win), but
# `systemctl enable` hands them to update-rc.d, which aborts ("no runlevel symlinks to modify") when they are missing.
rm -f /etc/systemd/system/multi-user.target.wants/smbd.service \
    /etc/systemd/system/multi-user.target.wants/nmbd.service \
    /etc/systemd/system/multi-user.target.wants/winbind.service \
    /etc/systemd/system/multi-user.target.wants/samba-ad-dc.service \
    /etc/systemd/system/multi-user.target.wants/sssd.service \
    /etc/systemd/system/smb.service \
    /etc/systemd/system/nmb.service \
    /etc/systemd/system/samba.service
rm -rf /etc/systemd/system/sssd.service.wants
# enable (then disable) must work on each of them
for unit in smbd nmbd winbind samba-ad-dc sssd; do
    systemctl enable "$unit" >/dev/null 2>&1
    systemctl disable "$unit" >/dev/null 2>&1
done
if ls /etc/systemd/system/*.wants/ | grep -E 'smb|nmb|winbind|samba|sssd'; then echo "domain.sh: a unit is still enabled" >&2; exit 1; fi
