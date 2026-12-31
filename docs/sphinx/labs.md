# Current labs

The labs that come with SysResEval, by subject. The file is the name of the lab in its directory;
the status says which directory that is:

- **Published**: in `lab/sre/`. The students find the lab in the list and start it.
- **Draft**: in `lab/sre/_DRAFT_misc/`. The lab is still being written or tested, and may be
  incomplete or have errors. It is not in the list, and a student does not start it
  ([Hidden labs and directories](features.md#hidden-labs-and-directories)).

```{table}
:widths: 20 27 41 12

| Lab | File | Description | Status |
|---|---|---|---|
| **Linux system administration** | | | |
| Linux shell | `linux-shell.py` | Moving around the file system, searching files and logs, copying, links, redirections and a first shell script. | Draft |
| Shell scripting 1 | `linux-scripting1.py` | Bash scripts: arguments and quoting, tests and exit statuses, loops over files and lines, expansions and arrays. | Draft |
| Shell scripting 2 | `linux-scripting2.py` | Functions and a shared library, making a fragile script robust, a script run by a systemd timer. | Draft |
| awk 1 | `awk1.py` | Records, fields and patterns, computing with `printf`, associative arrays, on system files and logs. | Draft |
| awk 2 | `awk2.py` | Strings and regular expressions, several input files, parameters, multi-line records, a complete awk script. | Draft |
| sed 1 | `sed1.py` | Selecting lines with addresses and ranges, then deleting, inserting and changing them. | Draft |
| sed 2 | `sed2.py` | Substitutions with groups and back-references, regular expressions, editing configuration files in place. | Draft |
| sed 3 | `sed3.py` | The hold space, multi-line patterns and loops, a shell script that writes a sed script. | Draft |
| Linux accounts | `linux-users.py` | Users and groups, password policies, sudo rights, permissions and special bits, ACLs. | Draft |
| Linux processes and services | `linux-processes.py` | Observing and signalling processes, managing systemd services, writing a unit, repairing one that fails. | Draft |
| Scheduled tasks and logs | `linux-scheduling.py` | cron and at, systemd timers, reading and limiting the journal, logrotate. | Draft |
| Debian packages | `linux-packages.py` | dpkg queries and local packages, a signed APT repository, upgrades, holds and downgrades, clean removal. | Draft |
| Archives and backups | `linux-backup.py` | tar and compression, selective restore and checksums, rsync mirrors, a backup over SSH, snapshots with hard links. | Draft |
| Logical volumes | `lvm.py` | Volume groups and volumes, resizing, replacing a disk, snapshots, thin pools, mirrors and a failed disk, repairs; encryption, cache and RAID 5 as bonuses. | Draft |
| Host performance | `host-performance.py` | Finding what slows a host down: processor, memory, disks, the limits of systemd, three days of `sar` records, repairs; pressure alerts, slices and compressed swap as bonuses. | Draft |
| **Ethernet and local networks** | | | |
| Network bridges | `bridge.py` | A Linux bridge between two switches: MAC table, layer-2 filtering with nftables, an address on the bridge, spanning tree. | Published |
| VLANs | `vlan.py` | 802.1Q sub-interfaces, a router on a stick, VLANs extended by bridges, a VLAN-aware bridge, a brouter. | Published |
| LACP and LLDP | `lacp-lldp.py` | Neighbour discovery with lldpd, active-backup and LACP bonds, aggregates in Linux switches. | Draft |
| VRRP and keepalived | `vrrp.py` | A redundant gateway: virtual addresses, sync group, health checks, load sharing, VRRPv3 for IPv6. | Draft |
| Wi-Fi | `wifi.py` | A first access point, WPA2 and WPA3, one account per user with 802.1X, a client that checks its server, several networks on one access point, roaming as a bonus. | Draft |
| **IP, transport and quality of service** | | | |
| Wireshark | `wireshark.py` | Capturing traffic and reading it: Ethernet, IP and TCP headers, an HTTP exchange, a DNS query, retransmissions. | Published |
| MTU | `mtu.py` | IPv4 fragmentation, path MTU discovery, a black hole and its repair, the MTU of a GRE tunnel. | Published |
| Latency | `latency.py` | Measuring the delay of an opaque network, first in total, then in each direction with a routing loop. | Published |
| IPv6 | `ipv6.py` | Addressing, neighbour discovery and static routes, SLAAC, DHCPv6, path MTU, a 6in4 tunnel. | Draft |
| IPv6 transition | `ipv6-transition.py` | Dual stack with a broken path, NAT64, DNS64, 464XLAT and DS-Lite. | Draft |
| TCP | `tcp.py` | Connection set-up and close, options, the receive window, Nagle's algorithm, congestion control, Multipath TCP. | Draft |
| Sockets in Python | `sockets.py` | Programs that open sockets: a client of a text protocol, servers for one client then for many, binary messages, UDP with lost datagrams, a program made a systemd service, three programs to repair; bonuses with TLS, one loop for two hundred clients, socket activation. | Draft |
| Sockets in C | `sockets-c.py` | The same programs in C, from skeletons that hold everything but the network code: `getaddrinfo()`, short reads and writes, `errno`, SIGPIPE, threads and a mutex, byte order, `sigaction()`, false lengths and buffers that must not overflow (found with AddressSanitizer, `gdb`, `valgrind`), three programs to repair; bonuses with OpenSSL, one `poll()` loop, socket activation. | Draft |
| HTTP by hand | `http.py` | HTTP for those who will write web applications: requests typed byte by byte, an API driven with `curl` and `jq`, sessions, Basic authentication and tokens, caches and `ETag`, CORS, clients that cope with pages, limits and lost answers, three programs to repair; bonuses with the frames of a WebSocket, range requests, server-sent events, languages and compression. | Draft |
| QUIC and HTTP/3 | `quic.py` | Decrypting a QUIC capture, HTTP/3 with nginx, the DNS record that announces it, a firewall and the fallback to TCP, connection migration, address validation, 0-RTT in front of an application, three sites to repair; Caddy, version negotiation and UDP buffers as bonuses. | Draft |
| Traffic control | `tc.py` | `tc` on Linux: netem, tbf, htb, fq_codel and cake, filters and marks, incoming traffic through ifb. | Draft |
| Network performance | `network-performance.py` | Finding the bottleneck of a path, bandwidth-delay product and TCP buffers, CUBIC and BBR on a lossy link, bufferbloat. | Draft |
| **Routing** | | | |
| Static routing | `static_routing.py` | IP forwarding, default and indirect routes, then the same configuration made permanent. | Published |
| Traceroute and TTL | `traceroute.py` | Rebuilding a path with ping and with UDP datagrams, through a firewall too, a routing loop, asymmetric paths. | Published |
| RIP | `rip.py` | RIP with FRR: convergence and timers, passive interfaces, default and redistributed routes, metrics, authentication, RIPng. | Published |
| OSPF | `ospf.py` | OSPF with FRR: costs, DR and BDR, areas and summaries, external routes, stub areas, authentication, timers. | Published |
| IS-IS | `isis.py` | IS-IS with FRR: levels and areas, broadcast networks and the DIS, authentication, troubleshooting. | Published |
| BGP | `bgp.py` | eBGP and iBGP with FRR: outbound and inbound traffic, no transit, a customer AS, a route reflector. | Published |
| Policy routing | `policy-routing.py` | Several routing tables and `ip rule`: two ISPs, marks, a server on both uplinks, multipath routes, VRFs. | Published |
| Static routing 2 | `static_routing2.py` | Longest prefix match, summaries and null routes, /31 and unnumbered links, redirects and proxy ARP, backup routes. | Draft |
| Static routing 3 | `static_routing3.py` | Static routes with FRR and vtysh: floating and recursive routes, ECMP, BFD, saving and reloading, troubleshooting. | Draft |
| IS-IS: IPv6, segment routing and BFD | `isis-ipv6-sr-bfd.py` | IPv6 single and multi-topology, segment routing over MPLS, fast failure detection. | Draft |
| OSPFv3 and BGP for IPv6 | `ospfv3-bgp-ipv6.py` | An IPv6-only network with FRR: OSPFv3 areas, eBGP and iBGP, BGP policies, troubleshooting. | Draft |
| BGP security | `bgp-security.py` | Origin validation with RPKI, a limit on the prefixes of a neighbour, GTSM, remotely triggered black holes. | Draft |
| BGP at scale | `bgp-scaling.py` | Well-known communities, multipath over several sessions, confederations, route dampening. | Draft |
| Route redistribution | `redistribution.py` | Exchanging routes between static routes, RIP, OSPF and BGP; loops at two borders and the tags that prevent them. | Draft |
| Anycast | `anycast.py` | One DNS address announced from several sites, with OSPF and with BGP: backup instance, health check, troubleshooting. | Draft |
| IP multicast | `multicast.py` | IGMP and snooping, PIM-SM with a rendezvous point, PIM-SSM, MSDP between two domains, troubleshooting. | Draft |
| **MPLS, overlays and SDN** | | | |
| MPLS | `mpls.py` | A label-switched path built by hand, LDP, segment routing with OSPF, troubleshooting. | Draft |
| MPLS VPN | `mpls-vpn.py` | BGP/MPLS layer-3 VPNs, customer routers in BGP, shared services between VPNs, traffic engineering with segment routing. | Draft |
| VXLAN and EVPN | `vxlan-evpn.py` | Static VXLAN tunnels, the EVPN control plane with a route reflector, routing between VNIs, troubleshooting. | Draft |
| EVPN and MPLS | `evpn-mpls.py` | Two data centres joined over an operator's MPLS VPN, a gateway between EVPN and the VPN, troubleshooting. | Draft |
| SDN 1 | `sdn1.py` | A first Open vSwitch bridge, OpenFlow rules written by hand, a reactive controller, a switch managed from the network, a REST API. | Draft |
| SDN 2 | `sdn2.py` | A two-table pipeline against spoofing, load balancing and failover groups, a controller application in Python. | Draft |
| Open vSwitch | `openvswitch.py` | VLAN trunks, an LACP bond, VXLAN and Geneve tunnels, a stateful firewall, port mirroring and rate limiting. | Draft |
| SD-WAN | `sdwan.py` | WireGuard tunnels over two transports, BGP on top, routing by application, local breakout, reacting to a degraded link. | Draft |
| **Mobile networks** | | | |
| 5G core network | `5g-core.py` | Open5GS and UERANSIM: subscribers, a first cell, a phone and its sessions, the user plane, a second slice, troubleshooting. | Draft |
| **Firewalls and NAT** | | | |
| nftables: host firewall | `nftables-filter1.py` | The input chain of a machine: default policy, drop and reject, connection tracking, rule order, logging. | Published |
| nftables: network firewall | `nftables-filter2.py` | The firewalls of a client, of a server and of a router between the outside, a DMZ and the internal network. | Published |
| nftables: NAT | `nftables-nat.py` | Masquerade, one-to-one NAT, port forwarding and hairpin NAT, load balancing, a transparent proxy, NAT and filtering. | Published |
| nftables: advanced features | `nftables-misc.py` | Named sets as block and allow lists, reject or drop, rate limiting, counters and logs. | Published |
| **Tunnels and VPN** | | | |
| SSH | `ssh.py` | Password and key logins, the agent and its forwarding, disabling passwords, one command on several machines with `dsh`. | Published |
| SSH 2 | `ssh2.py` | Client configuration and jump hosts, local, remote and dynamic tunnels, host and user certificates, restricted accounts. | Published |
| OpenVPN | `openvpn.py` | A point-to-point tunnel, a PKI and remote access, site to site, full tunnel with NAT, revoking a certificate. | Draft |
| WireGuard | `wireguard.py` | A first tunnel by hand, wg-quick, a roaming laptop behind a NAT box, site to site, full tunnel, removing a peer. | Draft |
| IPsec and IKEv2 | `ipsec.py` | ESP by hand, strongSwan tunnels with a shared key then certificates, a road warrior behind NAT, a gateway's firewall. | Draft |
| **Security** | | | |
| LAN attacks | `lan-attacks.py` | ARP poisoning, rogue DHCP server and ICMP redirect in a closed network, and the defence against each. | Draft |
| Switch attacks | `lan-attacks2.py` | MAC flooding, a rogue DHCP server, the native VLAN of a trunk, spanning tree takeover, ARP and IP spoofing, and the defence of the switch against each; HTTPS against a man in the middle; MACsec as a bonus. | Draft |
| IPv6 LAN attacks | `lan-attacks3.py` | Rogue router advertisements, NDP spoofing, a rogue DHCPv6 server, a flood of advertisements, and the defence of the switch against each; MACsec as a bonus. | Draft |
| Scanning and hardening | `scan-hardening.py` | Auditing a network with nmap and its scripts, then reducing what four servers expose. | Draft |
| Host security | `host-security.py` | A host that watches itself: audit rules, an AppArmor profile, a file integrity reference kept elsewhere, the findings of Lynis, the traces of an intrusion. | Draft |
| Suricata and fail2ban | `suricata-fail2ban.py` | An intrusion detection sensor, signatures of one's own, false positives, inline prevention, banning repeated failed logins. | Draft |
| Network security monitoring | `nsm-forensics.py` | A Zeek sensor and its scripts, the investigation of an incident in a capture, a Cowrie honeypot. | Draft |
| Web security 1 | `web-attacks.py` | Injections, cross-site scripting and path traversal on a vulnerable shop, then a web application firewall in front of it. | Draft |
| Web security 2 | `web-attacks2.py` | Flaws a firewall does not see: access control, CSRF, SSRF, file upload, session fixation; each is shown, then repaired. | Draft |
| Denial of service | `dos.py` | Capped attacks inside the lab and their mitigations: SYN flood, connection flood, slowloris, DNS amplification. | Draft |
| ICMP tunnelling | `icmp-tunnel.py` | A TCP session hidden in pings: using it, spotting it in a capture, detecting it with Suricata, blocking it. | Draft |
| AAA | `aaa.py` | FreeRADIUS with local users, LDAP and one-time passwords, 802.1X on a switch, Kerberos. | Draft |
| Single sign-on | `sso.py` | The OAuth 2 code flow and PKCE by hand, checking an ID token, an OpenID Connect provider and its Apache clients, single logout. | Draft |
| TLS | `tls.py` | A certification authority with OpenSSL, HTTPS on nginx and Apache, client certificates, revocation, ACME with step-ca. | Draft |
| **Network services** | | | |
| DHCP | `dhcp.py` | A client, two servers with fixed addresses, a relay, a route handed out by option 121, failover between the two servers. | Published |
| DNS 1 | `dns1.py` | Querying a zone with `dig`, a caching resolver with unbound, a first authoritative zone with BIND. | Published |
| DNS 2 | `dns2.py` | A resolver on a private root, a delegated zone and its reverse, secondaries, dynamic updates, views, troubleshooting. | Draft |
| DNS 3 | `dns3.py` | DNSSEC: validation, signing a zone, NSEC3, DANE and SSHFP, troubleshooting. | Draft |
| DNS 4 | `dns4.py` | Encrypted DNS: DoT and DoH servers and clients, forwarding over TLS, zone transfers over TLS, troubleshooting. | Draft |
| NTP and chrony | `ntp.py` | Offset and delay by hand, public servers of which one lies, a time server for the offices, symmetric keys, NTS. | Draft |
| LDAP | `ldap.py` | An OpenLDAP directory of Unix accounts, logins through it, access rules, TLS, replication as a bonus. | Draft |
| NFS | `nfs.py` | Exports, permanent mounts, user identities, an NFSv4 tree behind a firewall, failures and locks, Kerberos, repairs; TLS, autofs and quotas as bonuses. | Draft |
| iSCSI | `iscsi.py` | A target and its access list, a disk for a client, CHAP both ways, two paths with multipath, disks that grow in use, repairs; a reservation, a thin volume and an encrypted disk as bonuses. | Draft |
| File services | `file-services.py` | A Samba server and its clients, FTP over TLS behind a firewall, network boot with DHCP, TFTP and iPXE, troubleshooting. | Draft |
| Active Directory with Samba | `samba-ad.py` | A domain and its accounts, a Linux workstation and a file server as members, a second controller, troubleshooting. | Draft |
| Mail 1 | `mail1.py` | SMTP by hand, a Postfix server, aliases, the queue, an authenticated relay, IMAP. | Draft |
| Mail 2 | `mail2.py` | Securing a mail service: TLS, authenticated submission, LMTP and Sieve, SPF, DKIM and DMARC, anti-spam. | Draft |
| Reverse proxy | `reverse-proxy.py` | nginx in front of a web application, a Varnish cache, HAProxy with health checks, a virtual address with keepalived. | Draft |
| Forward proxy | `forward-proxy.py` | Squid with authentication and filtering, HTTPS by name and by decryption, interception, automatic client configuration, cache. | Draft |
| Web hosting | `web-hosting.py` | Virtual hosts on Apache and nginx, PHP-FPM, a MariaDB server to clean up, WordPress. | Draft |
| MariaDB | `mariadb.py` | Configuration, securing an inherited server, schema and SQL, privileges, backups, point-in-time recovery, replication, indexes. | Draft |
| PostgreSQL | `postgresql.py` | Clusters and settings, roles, constraints, PL/pgSQL, indexes, WAL archive and recovery, a standby server. | Draft |
| MongoDB | `mongodb.py` | A server and its accounts, documents and their rules, aggregation, indexes, Python programs, recovery, a replica set, troubleshooting. | Draft |
| Cluster with Pacemaker | `ha-cluster.py` | A three-node cluster, an address and a web server it owns, maintenance, fencing, a MariaDB primary that moves, troubleshooting. | Draft |
| VoIP | `voip.py` | Asterisk and softphones: accounts, dialplan, RTP and codecs, voicemail and menus, a trunk between sites, NAT. | Draft |
| ISP access network | `isp-access.py` | PPPoE sessions, RADIUS accounts, IPv6 prefix delegation, carrier-grade NAT, a rate per subscriber, troubleshooting. | Draft |
| MQTT | `mqtt.py` | Topics and retained messages, quality of service, a sensor as a service, access rules, TLS, a bridge to the cloud. | Draft |
| RabbitMQ | `rabbitmq.py` | Exchanges and queues, a worker and a sender that lose nothing, policies, TLS, a cluster of three nodes, troubleshooting. | Draft |
| **Monitoring and logging** | | | |
| SNMP | `snmp.py` | Querying a router, SNMPv2c and SNMPv3 agents, traps, measuring a rate from interface counters. | Draft |
| Nagios | `nagios.py` | Hosts and services, local checks through NRPE, SNMP checks, a plugin of one's own, notifications. | Draft |
| Prometheus | `prometheus.py` | Exporters, PromQL queries, probes from outside, recording and alerting rules, Alertmanager. | Draft |
| Syslog | `rsyslog.py` | A central collector with rsyslog: forwarding with a queue, application files, TLS on both sides, log rotation. | Draft |
| NetFlow | `netflow.py` | Exporting flows with softflowd, collecting them, finding a heavy transfer, a scan and a beacon with nfdump. | Draft |
| Observability | `observability.py` | Logs with Alloy and Loki, Grafana as code, service level objectives and their alerts, traces with OpenTelemetry and Jaeger. | Draft |
| **Automation and containers** | | | |
| Git 1 | `git1.py` | Commits, searching the history, undoing mistakes, merging and conflicts, rewriting a branch. | Draft |
| Git 2 | `git2.py` | Working with a remote, a server over SSH, hooks on both sides, signed commits and tags. | Draft |
| Ansible | `ansible.py` | Inventory and ad hoc commands, playbooks, a role, templates, Vault, a router configured by Ansible. | Draft |
| Network automation | `network-automation.py` | Python programs that read FRR routers with Netmiko, write their configurations from an inventory, apply a change and go back when a session is lost, find drift and roll out router by router; Git history, confirmed change and parallel reading as bonuses. | Draft |
| Vagrant | `vagrant.py` | A first environment, provisioning by files, shell and Ansible, several machines, synced folders, networks. | Draft |
| A container by hand | `containers.py` | What Docker and Podman do, with the commands of the system: namespaces, `pivot_root`, the layers of an image, a bridge and a published port, control groups, capabilities; an OCI bundle, a seccomp filter and a small engine as bonuses. | Draft |
| Docker | `docker.py` | Images and containers, a Dockerfile, volumes, networks and what they do in the kernel, a registry, limits and hardening. | Draft |
| Docker Compose | `docker-compose.py` | Applications of several containers: networks, volumes, configuration and secrets, health checks, replicas. | Draft |
| Podman 1 | `podman1.py` | Containers without a daemon, registries and short names, skopeo, building and signing images, user namespaces. | Draft |
| Podman 2 | `podman2.py` | Rootless containers: subordinate ids, networks and low ports, file ownership, pods, limits. | Draft |
| Podman 3 | `podman3.py` | Containers as systemd services with Quadlet, health checks, automatic updates, Kubernetes YAML, the API. | Draft |
| Kubernetes | `kubernetes.py` | A k3s cluster: deployments and updates, configuration, probes, exposed services, storage, network policies, scheduling. | Draft |
| CI/CD | `cicd.py` | A Forgejo forge: reviews, tests on every push, images in a registry, deployments over SSH, a rollback, a leaked token. | Draft |
| OpenTofu | `opentofu.py` | Infrastructure as code on Docker: variables, modules, the state and its drift, workspaces, secrets, troubleshooting. | Draft |
| OpenBao | `openbao.py` | A secrets manager: set-up, versioned secrets, policies, database accounts on demand, an application's identity, encryption. | Draft |
```
