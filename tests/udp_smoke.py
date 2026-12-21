"""Check a DLR1 round trip without pairing, registering a peer or logging addresses."""
import argparse
from ipaddress import IPv4Address
import secrets
import socket
import sys


def probe(target, port):
    header = b"DLR1\x01\x02\x00\x00" + secrets.token_bytes(48)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((str(target), port))
        sock.send(header.ljust(408, b"\0"))
        reply = sock.recv(409)
        local_port = sock.getsockname()[1]

    if (len(reply) != 408 or reply[:56] != b"DLR1\x02" + header[5:]
            or not any(reply[56:88]) or any(reply[94:])):
        raise ValueError("invalid or unrelated DLR1 response")
    observed = IPv4Address(reply[88:92])
    observed_port = int.from_bytes(reply[92:94], "big")
    if observed.is_unspecified or observed.is_multicast or not observed_port:
        raise ValueError("invalid observed endpoint")
    return observed, observed_port == local_port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", type=IPv4Address, help="direct coordinator IPv4 address")
    parser.add_argument("--port", type=int, default=47990)
    parser.add_argument("--require-public", action="store_true",
                        help="fail if the coordinator observes a non-public source")
    parser.add_argument("--expect-ip", type=IPv4Address, help="expected source after NAT")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or args.address.is_unspecified or args.address.is_multicast:
        parser.error("provide a unicast address and a port between 1 and 65535")
    try:
        observed, same_port = probe(args.address, args.port)
    except (OSError, ValueError) as error:
        sys.exit(f"UDP probe failed ({error})")
    if args.require_public and not observed.is_global:
        sys.exit("UDP reply received, but the observed source is not public")
    if args.expect_ip and observed != args.expect_ip:
        sys.exit("UDP reply received, but the observed source differs from the expected IP")
    print("DLR1 reply received,", "public" if observed.is_global else "non-public",
          "source, port", "unchanged" if same_port else "translated")


if __name__ == "__main__":
    main()
