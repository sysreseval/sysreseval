#!/bin/bash
# The certificates of the SRE web site: one private CA, a certificate per pool host (the agent)
# and a client certificate for the portal, so that the portal and the agents authenticate each
# other (mutual TLS, see "Securing the pool" in the installation page of the documentation).
#
#   scripts/web-tls.sh init-ca <dir>                     ca.key + ca.crt (10 years) in <dir>
#   scripts/web-tls.sh agent <dir> <name> <san>...       <name>.key + <name>.crt signed by the CA (1 year);
#                                                        the SANs are the names of the agent's URL in web.toml:
#                                                        IP:10.0.0.11, DNS:a01.example.org (a bare value is
#                                                        taken as an IP address when it is one, a DNS name else)
#   scripts/web-tls.sh portal <dir> [<name>]             <name>.key + <name>.crt (default portal), a client certificate
#   scripts/web-tls.sh renew <dir> <name>                <name>.crt made again by the CA: the same key, subject,
#                                                        names and usage, new dates (the file is replaced once
#                                                        the new certificate is checked)
#
# Keys are written mode 0600 and never overwritten; nothing else is written or removed (the CSR
# goes through a pipe).
# Needs openssl.  Then: agent.toml tls_cert / tls_key / tls_ca, web.toml [pool] ca /
# client_cert / client_key, https:// URLs in [[hosts]].
#
# From the environment: CERT_DAYS (365) and CA_DAYS (3650), the days a certificate and the CA
# are valid; CA_SUBJECT ("SysResEval web CA"), the common name of a CA made by init-ca (two CAs
# of one site are told apart by it).
set -euo pipefail

die() { echo "web-tls: $*" >&2; exit 1; }
usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; }

CA_DAYS="${CA_DAYS:-3650}"
CERT_DAYS="${CERT_DAYS:-365}"
CA_SUBJECT="${CA_SUBJECT:-SysResEval web CA}"
[[ $CA_DAYS =~ ^[1-9][0-9]*$ ]] || die "CA_DAYS must be a number of days"
[[ $CERT_DAYS =~ ^[1-9][0-9]*$ ]] || die "CERT_DAYS must be a number of days"
# the name goes into an openssl subject (/CN=...), where / + \ and , are syntax
[[ -n $CA_SUBJECT && $CA_SUBJECT != *[/+\\,]* ]] || die "CA_SUBJECT cannot be empty nor hold / + \\ or ,"

new_key() {   # new_key FILE: an EC P-256 private key, readable by its owner only
    (umask 077; openssl ecparam -genkey -name prime256v1 -noout -out "$1")
}

san_list() {  # san_list VALUE...: "IP:…,DNS:…" with the prefixes guessed when absent
    local out="" v
    for v in "$@"; do
        case "$v" in
            IP:*|DNS:*|email:*|URI:*) ;;
            *) if [[ $v =~ ^[0-9.]+$ || $v == *:* ]]; then v="IP:$v"; else v="DNS:$v"; fi;;
        esac
        out="${out:+$out,}$v"
    done
    printf '%s' "$out"
}

sign() {      # sign DIR NAME EXTENSIONS: a key and a certificate signed by DIR/ca
    local dir="$1" name="$2" extensions="$3"
    [ -f "$dir/ca.key" ] && [ -f "$dir/ca.crt" ] || die "no CA in $dir (run: $0 init-ca $dir)"
    [ -e "$dir/$name.key" ] && die "$dir/$name.key exists: not overwritten"
    new_key "$dir/$name.key"
    # the request goes through the pipe, the extensions through a process substitution: no temp file
    openssl req -new -key "$dir/$name.key" -subj "/CN=$name" \
        | openssl x509 -req -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days "$CERT_DAYS" -sha256 \
            -extfile <(printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n%s\n' \
                              "$extensions") \
            -out "$dir/$name.crt"
    chmod 0644 "$dir/$name.crt"
    echo "web-tls: $dir/$name.key and $dir/$name.crt written"
}

renew() {     # renew DIR NAME: DIR/NAME.crt signed again by DIR/ca, its key and extensions kept
    local dir="$1" name="$2" new said
    [ -f "$dir/ca.key" ] && [ -f "$dir/ca.crt" ] || die "no CA in $dir"
    [ "$name" != ca ] || die "the CA is not renewed (its certificate is the one every host trusts)"
    [ -f "$dir/$name.key" ] && [ -f "$dir/$name.crt" ] || die "no $dir/$name.key and $dir/$name.crt to renew"
    new="$dir/$name.crt.new"
    # a certificate given to x509 -CA is signed again as it is: new serial and dates, the
    # subject and every extension (names, usage) kept.  openssl 3 and later say on the way that
    # the certificate "is not self-signed" (errors 20 and 21): kept for a failure only
    if ! said=$(openssl x509 -in "$dir/$name.crt" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
                    -days "$CERT_DAYS" -sha256 -out "$new" 2>&1); then
        rm -f "$new"
        die "$dir/$name.crt could not be signed again: $said"
    fi
    if ! openssl verify -CAfile "$dir/ca.crt" "$new" >/dev/null 2>&1 \
            || [ "$(openssl x509 -in "$new" -noout -pubkey)" != "$(openssl pkey -in "$dir/$name.key" -pubout)" ]; then
        rm -f "$new"
        die "the new certificate of $name does not check against the CA and the key: $dir/$name.crt left as it was"
    fi
    chmod 0644 "$new"
    mv -f "$new" "$dir/$name.crt"
    echo "web-tls: $dir/$name.crt renewed ($CERT_DAYS days)"
}

command -v openssl >/dev/null || die "openssl is not installed"
case "${1:-}" in
    init-ca)
        [ $# -eq 2 ] || { usage; exit 1; }
        dir="$2"; mkdir -p "$dir"
        [ -e "$dir/ca.key" ] && die "$dir/ca.key exists: not overwritten"
        new_key "$dir/ca.key"
        openssl req -x509 -new -key "$dir/ca.key" -subj "/CN=$CA_SUBJECT" -days "$CA_DAYS" -sha256 \
            -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -addext "subjectKeyIdentifier=hash" \
            -out "$dir/ca.crt"
        chmod 0644 "$dir/ca.crt"
        echo "web-tls: CA written: $dir/ca.key (keep it private) and $dir/ca.crt (copy it to every host)";;
    agent)
        [ $# -ge 4 ] || { usage; exit 1; }
        sign "$2" "$3" "extendedKeyUsage=serverAuth
subjectAltName=$(san_list "${@:4}")";;
    portal)
        [ $# -ge 2 ] && [ $# -le 3 ] || { usage; exit 1; }
        sign "$2" "${3:-portal}" "extendedKeyUsage=clientAuth";;
    renew)
        [ $# -eq 3 ] || { usage; exit 1; }
        renew "$2" "$3";;
    -h|--help) usage;;
    *) usage; exit 1;;
esac
