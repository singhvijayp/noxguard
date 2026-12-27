"""Small TCP connect scan to test rule NG-007 on YOUR OWN lab machine.

Refuses any address that is not private or loopback.
"""
import argparse
import socket
from ipaddress import ip_address


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="lab machine's IP address")
    parser.add_argument("--ports", type=int, default=50, choices=range(15, 1025),
                        metavar="15-1024")
    args = parser.parse_args()
    address = ip_address(args.target)
    if not (address.is_private or address.is_loopback):
        raise SystemExit("Only private lab addresses may be scanned.")
    open_ports = []
    for port in range(1, args.ports + 1):
        with socket.socket() as connection:
            connection.settimeout(0.3)
            if connection.connect_ex((str(address), port)) == 0:
                open_ports.append(port)
    print(f"Probed {args.ports} ports on {address}; open: {open_ports}")


if __name__ == "__main__":
    main()
