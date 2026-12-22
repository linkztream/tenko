#!/usr/bin/env python3
"""What the Active Directory rows of the security round (deploy/security/ad.sh) send: dynamic
updates, zone transfers and queries on the wire, and the pushes of a synthetic mirror.
Python standard library only.

    adkit.py --source 192.0.2.99 update --proto udp --name host.updates.example.test
    adkit.py --source 192.0.2.11 query --name host.updates.example.test
    adkit.py --source 192.0.2.98 transfer --proto tcp --type ixfr
    adkit.py --source 192.0.2.30 push --state S --mirror ID --token-file F --sequence 1
    adkit.py --self-test

Each command sends one request from --source and prints one line: the RCODE's name, the
address a query found, what a transfer held, or a push's status and code with the parameters
that say why. No answer is a line too (`no answer: ...`, exit status 1), so that the caller
never takes silence for a refusal. A token comes from a file and is never printed.
"""

import argparse
import contextlib
import datetime
import http.client
import io
import json
import os
import socket
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
# `python3 -I` leaves the script's directory out; at the end, so that nothing in it can take
# the place of a module of the standard library.
sys.path.append(HERE)

from dnswire import build_query, recv_exact  # noqa: E402
from nodeapi import API, Client  # noqa: E402

A, SOA, IXFR, AXFR = 1, 6, 251, 252
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED", 9: "NOTAUTH"}
TIMEOUT = 10

# The envelope's form is the one the exporter's tests and the server's share.
SNAPSHOT = os.path.join(HERE, "../../crates/tenko-core/tests/fixtures/mirror/snapshot.json")
# The bound of a push body, 8 MiB (docs/api/openapi.json, push_mirror_snapshot).
MAX_BODY = 8 << 20


def build_update(zone, name, address):
    """An unsigned UPDATE that adds one A record (RFC 2136 section 2)."""
    header = struct.pack(">HHHHHH", 0x1234, 5 << 11, 1, 0, 1, 0)
    record = build_query(name, A)[12:] + struct.pack(">IH", 60, 4) + socket.inet_aton(address)
    return header + build_query(zone, SOA)[12:] + record


def build_transfer(zone, qtype):
    """A transfer request; an IXFR names serial 1 as the one the client has (RFC 1995)."""
    query = build_query(zone, qtype)
    if qtype != IXFR:
        return query
    soa = build_query(zone, SOA)[12:] + struct.pack(">IH", 0, 22) + b"\0\0" + struct.pack(">5I", 1, 0, 0, 0, 0)
    return query[:8] + struct.pack(">HH", 1, 0) + query[12:] + soa


def read_name(data, at):
    """The name at `at` and the offset behind it (RFC 1035 section 4.1.4)."""
    labels, end = [], None
    for _ in range(256):
        length = data[at]
        if length >= 0xC0:
            end = end or at + 2
            at = struct.unpack_from(">H", data, at)[0] & 0x3FFF
        elif length:
            labels.append(data[at + 1 : at + 1 + length].decode("ascii", "replace"))
            at += 1 + length
        else:
            return ".".join(labels), end or at + 1
    raise ValueError("a name of the answer does not end")


def read_message(data):
    """The flags and the records, (name, type, data) each, of a message."""
    _, flags, questions, *counts = struct.unpack_from(">6H", data)
    at, records = 12, []
    for _ in range(questions):
        at = read_name(data, at)[1] + 4
    for _ in range(sum(counts)):
        name, at = read_name(data, at)
        rtype, _, _, length = struct.unpack_from(">HHIH", data, at)
        records.append((name, rtype, data[at + 10 : at + 10 + length]))
        at += 10 + length
    return flags, records


def rcode(flags):
    return RCODES.get(flags & 15, f"RCODE {flags & 15}")


def ask(args, message):
    """Sends `message` once and yields the answers as the caller reads them."""
    udp = args.proto == "udp"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.settimeout(TIMEOUT)
        s.bind((args.source, 0))
        s.connect((args.server, 53))
        s.sendall(message if udp else struct.pack(">H", len(message)) + message)
        while True:
            data = s.recv(65535) if udp else recv_exact(s, struct.unpack(">H", recv_exact(s, 2))[0])
            if data[:2] != message[:2]:
                raise ValueError("the answer has another identifier")
            yield read_message(data)


def update(args):
    return rcode(next(ask(args, build_update(args.zone, args.name, "192.0.2.80")))[0])


def query(args):
    flags, records = next(ask(args, build_query(args.name, A)))
    return " ".join(socket.inet_ntoa(data) for _, rtype, data in records if rtype == A) or rcode(flags)


def transfer(args):
    message = build_transfer(args.zone, {"axfr": AXFR, "ixfr": IXFR}[args.type])
    return read_transfer(ask(args, message), args.proto == "udp")


def read_transfer(answers, udp):
    """What the answers of a transfer held. A refusal, or a stream that breaks off, names the
    records that came with it or before it: they left the node."""
    types = []
    try:
        for flags, records in answers:
            types += ["SOA" if rtype == SOA else str(rtype) for _, rtype, _ in records]
            if flags & 15:
                return f"{rcode(flags)}, records: {len(types)}" if types else rcode(flags)
            if udp or not records or types.count("SOA") > 1:
                break
    except (OSError, ValueError, IndexError, struct.error) as error:
        if not types:
            raise
        return f"cut off ({error.__class__.__name__}), records: {len(types)}"
    return f"NOERROR, {types[0]} to {types[-1]}, records: {len(types)}" if types else "NOERROR, empty"


def envelope(sequence, wrong=None):
    """The push body: valid, or with a lease whose address is none, or one octet too long."""
    with open(SNAPSHOT, encoding="utf-8") as f:
        doc = json.load(f)
    doc["sequence"] = sequence
    doc["taken_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if wrong == "lease":
        doc["dhcp"]["leases"][0]["ip"] = "192.0.2.256"
    body = json.dumps(doc).encode()
    return body.ljust(MAX_BODY + 1) if wrong == "size" else body


def push(args):
    client = Client(args.state)
    client.state["connect"], client.source = args.server, args.source
    with open(args.token_file, encoding="utf-8") as f:
        headers = {"Authorization": f"Bearer {f.read().strip()}", "Content-Type": "application/json"}
    path = f"{API}/migrate/mirrors/{args.mirror}/snapshot"
    reply, raw = client.send("PUT", path, headers, envelope(args.sequence, args.wrong))
    doc = json.loads(raw)
    said = [f"{key}={doc['params'][key]}" for key in ("last", "path") if key in doc.get("params", {})]
    return " ".join([str(reply.status), *filter(None, [doc.get("code")]), *said])


def walk_passes(operations, answer):
    """The verdict of nodeapi.py's token_walk on a stand-in node with this many operations. Only
    the list calls the first public, only the document the second, so the walk must send both.
    The first gets `answer`, every other one is refused."""
    paths = {f"{API}/{i}": {"get": {"security": []} if i == 1 else {}} for i in range(operations)}
    document = {"security": [{"token": []}], "paths": paths}
    node = Client("")
    node.send = lambda *_: (argparse.Namespace(status=200), json.dumps(document).encode())
    node.walk_request = lambda _, target, *__: answer if target == f"{API}/0" else (403, "auth.forbidden")
    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
        public = os.path.join(tmp, "public.txt")
        with open(public, "w", encoding="utf-8") as f:
            f.write(f"GET {API}/0\n")
        return node.token_walk("made-up", public, os.path.join(tmp, "walk.jsonl"))


def self_test():
    zone, name = "updates.example.test", "host.updates.example.test"
    flags, records = read_message(build_update(zone, name, "192.0.2.80"))
    assert flags >> 11 == 5 and records == [(name, A, bytes([192, 0, 2, 80]))]
    _, records = read_message(build_transfer(zone, IXFR))
    assert [(name, rtype) for name, rtype, _ in records] == [(zone, SOA)]
    soa, a = (zone, SOA, b""), (name, A, b"")
    assert read_transfer([(0, [soa, a]), (5, [a])], False) == "REFUSED, records: 3"

    def broken_off():
        yield 0, [soa]
        raise ConnectionResetError

    assert read_transfer(broken_off(), False) == "cut off (ConnectionResetError), records: 1"
    # A compressed name, and one that points at itself.
    assert read_name(b"\4host\0\3www\xc0\0", 6) == ("www.host", 12)
    try:
        read_name(b"\xc0\0", 0)
    except ValueError:
        pass
    else:
        raise AssertionError("a name that points at itself was read")
    body = envelope(7, "size")
    assert len(body) == MAX_BODY + 1 and json.loads(body)["sequence"] == 7
    assert len(envelope(7)) < MAX_BODY
    refused = (403, "auth.forbidden")
    assert walk_passes(401, refused) and not walk_passes(400, refused) and not walk_passes(401, (200, None))
    return "adkit: self-test passed"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--server", default="192.0.2.53")
    ap.add_argument("--source", help="the address the request comes from")
    ap.add_argument("--zone", default="updates.example.test")
    sub = ap.add_subparsers(dest="cmd")
    for command in (update, query, transfer):
        p = sub.add_parser(command.__name__)
        p.set_defaults(run=command)
        p.add_argument("--proto", choices=("udp", "tcp"), default="udp")
        if command is transfer:
            p.add_argument("--type", choices=("axfr", "ixfr"), required=True)
        else:
            p.add_argument("--name", required=True)
    p = sub.add_parser("push")
    p.set_defaults(run=push)
    p.add_argument("--state", required=True)
    p.add_argument("--mirror", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--sequence", type=int, required=True)
    p.add_argument("--wrong", choices=("lease", "size"))
    args = ap.parse_args()
    if args.self_test:
        print(self_test())
        return
    if not (args.cmd and args.source):
        ap.error("a command and --source are needed")
    try:
        print(args.run(args))
    except (OSError, ValueError, IndexError, struct.error, http.client.HTTPException) as error:
        print(f"no answer: {error.__class__.__name__}")
        sys.exit(1)


if __name__ == "__main__":
    main()
