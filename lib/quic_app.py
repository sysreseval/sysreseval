#!/usr/bin/python3
"""Two small given services of the QUIC lab (``lab/sre/_DRAFT_misc/quic.py``), standard library only.

Copied into a machine by ``quic.install_quic_app()`` as ``/usr/local/sbin/quic-app``::

    quic-app shop PORT                  a shop, over HTTP on 127.0.0.1:PORT, behind the web server of the machine:
                                        ``/`` (the catalog) and ``/order`` (an order: an action, that must not be replayed)
    quic-app versions PORT VERSION...   on UDP PORT, the answer of a QUIC server to a version it does not know: a Version
                                        Negotiation packet that lists VERSION... (hexadecimal); it opens no connection

The shop trusts the header ``Early-Data: 1`` (RFC 8470), which the web server in front of it adds to a request that came in
0-RTT, before the end of the handshake: it serves the catalog, and answers ``425 Too Early`` to an order.  Its catalog says
what it was told (``early data: yes`` / ``no``), its journal has one line per request.

The pure functions (``shop_answer``, ``version_negotiation``) are imported by the unit tests.
"""
import http.server
import os
import socket
import struct
import sys

VERSION_1 = 0x00000001
MIN_DATAGRAM = 1200


def shop_answer(path, early):
    """``(status, text)`` of the shop for a request, *early*: it came in 0-RTT."""
    path = path.split('?')[0]
    if path == '/order':
        return (425, 'too early: send this order again after the handshake\n') if early else (200, 'order accepted\n')
    if path == '/':
        return 200, f"catalog of the shop\nearly data: {'yes' if early else 'no'}\n"
    return 404, 'no such page\n'


class Shop(http.server.BaseHTTPRequestHandler):
    server_version = 'shop'
    protocol_version = 'HTTP/1.1'

    def answer(self):
        length = self.headers.get('Content-Length', '')
        if length.isdigit():
            self.rfile.read(min(int(length), 65536))
        early = (self.headers.get('Early-Data') or '').strip() == '1'
        status, text = shop_answer(self.path, early)
        body = text.encode()
        self.send_response(status)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)
        print(f"{self.command} {self.path} early-data={'1' if early else '-'} -> {status}", flush=True)

    do_GET = do_POST = do_HEAD = answer

    def log_message(self, *_):
        pass


def version_negotiation(data, versions):
    """The Version Negotiation packet that answers the datagram *data* (RFC 9000 section 6.1, RFC 8999 section 6), or None
    when a server says nothing: a short header, a datagram under 1200 bytes, a Version Negotiation packet, a version it knows."""
    if len(data) < MIN_DATAGRAM or not data[0] & 0x80:
        return None
    version = struct.unpack('!I', data[1:5])[0]
    if version == 0 or version in versions:
        return None
    end = 6 + data[5]
    dcid, scid = data[6:end], data[end + 1:end + 1 + data[end]]
    first = 0x80 | (os.urandom(1)[0] & 0x7F)
    # the IDs come back swapped: the client finds its own as the destination
    return (bytes([first]) + bytes(4) + bytes([len(scid)]) + scid + bytes([len(dcid)]) + dcid
            + b''.join(struct.pack('!I', v) for v in versions))


def serve_versions(port, versions):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('0.0.0.0', port))
        while True:
            data, peer = sock.recvfrom(65535)
            answer = version_negotiation(data, versions)
            if answer:
                sock.sendto(answer, peer)


def main(argv):
    if len(argv) == 2 and argv[0] == 'shop':
        http.server.ThreadingHTTPServer(('127.0.0.1', int(argv[1])), Shop).serve_forever()
    elif len(argv) >= 3 and argv[0] == 'versions':
        serve_versions(int(argv[1]), [int(v, 16) for v in argv[2:]])
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
