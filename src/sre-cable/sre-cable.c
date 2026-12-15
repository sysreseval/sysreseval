/* sre-cable: a cable between two machines, the network mode 'cable' of the Podman engine.
 *
 *   sre-cable serve SOCKET
 *       The cable.  It makes the unix socket SOCKET, is given the interface (a tap) of each of its
 *       two ends by `join`, copies the frames between them, and gives each end the carrier the
 *       other end deserves: an end has its carrier when the other end is joined and
 *       administratively up.  It runs until it is stopped, as the account, with no privilege.
 *
 *   sre-cable join SOCKET INTERFACE PID
 *       Run in the network namespace of a machine, before its first process.  Attaches to its tap
 *       INTERFACE (made before, persistent) and passes the cable three descriptors: that tap, a
 *       netlink socket of the namespace (the cable reads there whether the interface is up), and a
 *       pidfd of PID, the first process of the machine: the cable learns there that the machine
 *       has ended, and lets go of its interface, which would otherwise outlive it.  Ends at once:
 *       nothing of this program stays in the namespaces of the machine.
 *
 * Linux only, libc only (`make sre-cable`).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#ifndef TUNSETCARRIER
#define TUNSETCARRIER _IOW('T', 226, int)
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#define LOWER_UP 0x10000        /* IFF_LOWER_UP of linux/if.h, which cannot be included with net/if.h */
#define FRAME_MAX 65536
#define BURST 64                /* frames copied from one end before the other end is looked at */
#define REPLY_MAX 128
#define PASSED 3                /* the descriptors `join` passes: tap, netlink, pidfd */

struct end {
    int tap, nl, pidfd;         /* -1: nothing is joined here */
    int ifindex;
    int up;                     /* administratively up */
    int lower_up;               /* the carrier the kernel reports, which only means something when up */
    int asked;                  /* the carrier last given to the tap */
};

static struct end ends[2];
static volatile sig_atomic_t stopping;

__attribute__((format(printf, 1, 2)))
static void say(const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    fputs("sre-cable: ", stderr);
    vfprintf(stderr, format, arguments);
    fputc('\n', stderr);
    va_end(arguments);
}

static void fail(const char *what)
{
    say("%s: %s", what, strerror(errno));
    exit(1);
}

static int unix_address(struct sockaddr_un *address, const char *path)
{
    memset(address, 0, sizeof *address);
    address->sun_family = AF_UNIX;
    if (strlen(path) >= sizeof address->sun_path) {
        say("the path of the socket is too long: %s", path);
        return -1;
    }
    strcpy(address->sun_path, path);
    return 0;
}

/* ---- the cable ------------------------------------------------------------------------ */

static int joined(const struct end *e)
{
    return e->tap >= 0;
}

static void forget(struct end *e)
{
    memset(e, 0, sizeof *e);
    e->tap = e->nl = e->pidfd = -1;
}

static void drop_end(int i, const char *why)
{
    struct end *e = &ends[i];
    say("end %d is free again: %s", i, why);
    close(e->tap);
    close(e->nl);
    close(e->pidfd);
    forget(e);
}

/* Each end gets the carrier the other end deserves. */
static void set_carriers(void)
{
    for (int i = 0; i < 2; i++) {
        struct end *e = &ends[i], *peer = &ends[1 - i];
        int carrier = joined(peer) && peer->up;
        if (!joined(e))
            continue;
        /* also when the machine changed the carrier itself (`ip link set eth0 carrier on`) */
        if (e->asked == carrier && !(e->up && e->lower_up != carrier))
            continue;
        if (ioctl(e->tap, TUNSETCARRIER, &carrier) < 0 && e->asked != carrier)
            say("end %d: carrier %s refused: %s", i, carrier ? "on" : "off", strerror(errno));
        e->asked = carrier;
        e->lower_up = carrier;  /* until netlink says otherwise */
    }
}

static void ask_link(int i)
{
    struct {
        struct nlmsghdr header;
        struct ifinfomsg info;
    } request;
    struct sockaddr_nl kernel;
    memset(&request, 0, sizeof request);
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof request.info);
    request.header.nlmsg_type = RTM_GETLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST;
    request.info.ifi_family = AF_UNSPEC;
    request.info.ifi_index = ends[i].ifindex;
    memset(&kernel, 0, sizeof kernel);
    kernel.nl_family = AF_NETLINK;
    if (sendto(ends[i].nl, &request, request.header.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof kernel) < 0)
        say("end %d: cannot ask the state of its interface: %s", i, strerror(errno));
}

static void on_netlink(int i)
{
    struct end *e = &ends[i];
    static char buffer[32768] __attribute__((aligned(NLMSG_ALIGNTO)));
    for (;;) {
        ssize_t received = recv(e->nl, buffer, sizeof buffer, MSG_DONTWAIT);
        if (received < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ENOBUFS) {     /* notifications were lost: ask the state again */
                ask_link(i);
                continue;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                drop_end(i, "its netlink socket cannot be read");
            return;
        }
        if (received == 0)
            return;
        int left = (int)received;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buffer; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
            if (h->nlmsg_type == NLMSG_ERROR) {
                if (((struct nlmsgerr *)NLMSG_DATA(h))->error) {        /* the answer to ask_link() */
                    drop_end(i, "its interface is not there");
                    return;
                }
                continue;
            }
            if (h->nlmsg_type != RTM_NEWLINK && h->nlmsg_type != RTM_DELLINK)
                continue;
            struct ifinfomsg *info = NLMSG_DATA(h);
            /* AF_BRIDGE messages tell of a bridge port: a port that leaves its bridge is a DELLINK */
            if (info->ifi_index != e->ifindex || info->ifi_family != AF_UNSPEC)
                continue;
            if (h->nlmsg_type == RTM_DELLINK) {
                drop_end(i, "its interface is gone");
                return;
            }
            e->up = !!(info->ifi_flags & IFF_UP);
            e->lower_up = !!(info->ifi_flags & LOWER_UP);
        }
    }
}

static void on_frames(int i)
{
    struct end *peer = &ends[1 - i];
    static char frame[FRAME_MAX];
    for (int k = 0; k < BURST; k++) {
        ssize_t length = read(ends[i].tap, frame, sizeof frame);
        if (length < 0) {
            if (errno == EINTR)
                continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                drop_end(i, "its interface cannot be read");
            return;
        }
        /* a frame the other end cannot take (interface down, for instance) is lost, as on a cable */
        if (joined(peer) && write(peer->tap, frame, (size_t)length) < 0)
            continue;
    }
}

static const char *join(const char *arguments, int *fds, int count)
{
    int ifindex = atoi(arguments), i;
    if (ifindex <= 0 || count != PASSED)
        return "error an interface index, a tap, a netlink socket and a pidfd are needed";
    for (i = 0; i < 2 && joined(&ends[i]); i++)
        ;
    if (i == 2)
        return "error the cable has its two ends already";
    ends[i].tap = fds[0];
    ends[i].nl = fds[1];
    ends[i].pidfd = fds[2];
    fds[0] = fds[1] = fds[2] = -1;      /* kept */
    ends[i].ifindex = ifindex;
    fcntl(ends[i].tap, F_SETFL, fcntl(ends[i].tap, F_GETFL) | O_NONBLOCK);
    ask_link(i);
    return "ok";
}

static void on_client(int listener)
{
    char text[64];
    char control[CMSG_SPACE(PASSED * sizeof(int))] __attribute__((aligned(sizeof(size_t))));
    int fds[PASSED] = {-1, -1, -1}, count = 0;
    const char *reply = "error unknown request";
    struct timeval patience = {1, 0};
    struct iovec iov = {text, sizeof text - 1};
    struct msghdr message;
    int client = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
    if (client < 0)
        return;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof patience);
    memset(&message, 0, sizeof message);
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof control;
    ssize_t length = recvmsg(client, &message, MSG_CMSG_CLOEXEC);
    if (length > 0) {
        text[length] = '\0';
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&message); c; c = CMSG_NXTHDR(&message, c))
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
                count = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
                memcpy(fds, CMSG_DATA(c), (size_t)count * sizeof(int));
            }
        if (!strncmp(text, "join ", 5))
            reply = join(text + 5, fds, count);
        send(client, reply, strlen(reply), MSG_NOSIGNAL);
    }
    for (int k = 0; k < PASSED; k++)
        if (fds[k] >= 0)
            close(fds[k]);
    close(client);
}

static void on_signal(int number)
{
    (void)number;
    stopping = 1;
}

static int serve(const char *path)
{
    struct sockaddr_un address;
    struct sigaction action;
    if (unix_address(&address, path) < 0)
        return 1;
    forget(&ends[0]);
    forget(&ends[1]);
    memset(&action, 0, sizeof action);
    action.sa_handler = on_signal;
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);
    signal(SIGPIPE, SIG_IGN);
    int listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (listener < 0)
        fail("socket");
    umask(077);
    unlink(path);       /* left by a cable that was killed: the directory is the one of this cable alone */
    if (bind(listener, (struct sockaddr *)&address, sizeof address) < 0 || listen(listener, 8) < 0)
        fail(path);
    while (!stopping) {
        struct pollfd watched[1 + 3 * 2];
        watched[0].fd = listener;
        for (int i = 0; i < 2; i++) {   /* a negative descriptor is not watched */
            watched[1 + 3 * i].fd = ends[i].tap;
            watched[2 + 3 * i].fd = ends[i].nl;
            watched[3 + 3 * i].fd = ends[i].pidfd;
        }
        for (int k = 0; k < 1 + 3 * 2; k++) {
            watched[k].events = POLLIN;
            watched[k].revents = 0;
        }
        if (poll(watched, 1 + 3 * 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            fail("poll");
        }
        for (int i = 0; i < 2; i++) {
            short tap = watched[1 + 3 * i].revents, nl = watched[2 + 3 * i].revents;
            if (joined(&ends[i]) && watched[3 + 3 * i].revents)
                drop_end(i, "its machine has ended");
            if (joined(&ends[i]) && nl)
                on_netlink(i);
            if (joined(&ends[i]) && (tap & POLLIN))
                on_frames(i);
            else if (joined(&ends[i]) && tap)
                drop_end(i, "its interface is gone");
        }
        if (watched[0].revents)
            on_client(listener);
        set_carriers();
    }
    unlink(path);
    return 0;
}

/* ---- an interface given to the cable --------------------------------------------------- */

static int give(const char *path, const char *interface, const char *pid)
{
    struct sockaddr_un address;
    struct sockaddr_nl links;
    struct ifreq request;
    char control[CMSG_SPACE(PASSED * sizeof(int))] __attribute__((aligned(sizeof(size_t))));
    char text[64], reply[REPLY_MAX];
    int fds[PASSED], off = 0;
    unsigned int index = if_nametoindex(interface);
    if (!index) {       /* TUNSETIFF would make one */
        say("no interface %s here", interface);
        return 1;
    }
    fds[0] = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fds[0] < 0)
        fail("/dev/net/tun");
    memset(&request, 0, sizeof request);
    request.ifr_flags = IFF_TAP | IFF_NO_PI;
    snprintf(request.ifr_name, sizeof request.ifr_name, "%s", interface);
    if (ioctl(fds[0], TUNSETIFF, &request) < 0)
        fail(interface);
    if (ioctl(fds[0], TUNSETCARRIER, &off) < 0)         /* no carrier until the cable says so */
        fail("TUNSETCARRIER");
    fds[1] = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    memset(&links, 0, sizeof links);
    links.nl_family = AF_NETLINK;
    links.nl_groups = RTMGRP_LINK;
    if (fds[1] < 0 || bind(fds[1], (struct sockaddr *)&links, sizeof links) < 0)
        fail("netlink");
    fds[2] = (int)syscall(SYS_pidfd_open, atoi(pid), 0);
    if (fds[2] < 0)
        fail("pidfd_open");

    if (unix_address(&address, path) < 0)
        return 1;
    int cable = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (cable < 0)
        fail("socket");
    if (connect(cable, (struct sockaddr *)&address, sizeof address) < 0)
        fail(path);
    snprintf(text, sizeof text, "join %u", index);
    struct iovec iov = {text, strlen(text)};
    struct msghdr message;
    memset(&message, 0, sizeof message);
    memset(control, 0, sizeof control);
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof control;
    struct cmsghdr *c = CMSG_FIRSTHDR(&message);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof fds);
    memcpy(CMSG_DATA(c), fds, sizeof fds);
    if (sendmsg(cable, &message, MSG_NOSIGNAL) < 0)
        fail("cannot talk to the cable");
    ssize_t length = recv(cable, reply, sizeof reply - 1, 0);
    if (length <= 0) {
        say("the cable did not answer");
        return 1;
    }
    reply[length] = '\0';
    if (strcmp(reply, "ok")) {
        say("%s", !strncmp(reply, "error ", 6) ? reply + 6 : reply);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "serve"))
        return serve(argv[2]);
    if (argc == 5 && !strcmp(argv[1], "join") && atoi(argv[4]) > 0)
        return give(argv[2], argv[3], argv[4]);
    fprintf(stderr, "usage: sre-cable serve SOCKET\n"
                    "       sre-cable join SOCKET INTERFACE PID\n");
    return 2;
}
