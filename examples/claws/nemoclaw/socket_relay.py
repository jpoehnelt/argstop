#!/usr/bin/env python3
"""Bidirectional Unix-socket <-> TCP relay for remote sandboxes.

Keeps `argstop-shim` strictly Unix-socket-only across remote backends such as
Modal, Daytona, and Kubernetes pods where direct host Unix socket bind-mounts
are unavailable.

Host side (next to `argstop broker`):
  python3 socket_relay.py host --listen 127.0.0.1:18443 --unix-socket /run/argstop/approval.sock

Sandbox side (next to `argstop-shim`):
  python3 socket_relay.py sandbox --unix-socket /run/argstop/approval.sock --connect 127.0.0.1:18443
"""

from __future__ import annotations

import argparse
import os
import socket
import threading


def parse_host_port(value: str) -> tuple[str, int]:
    if value.startswith("["):
        host, rest = value[1:].split("]", 1)
        if not rest.startswith(":"):
            raise ValueError(f"invalid host:port `{value}`")
        return host, int(rest[1:])
    host, port_str = value.rsplit(":", 1)
    return host, int(port_str)


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _bridge_pair(client: socket.socket, upstream: socket.socket) -> None:
    t1 = threading.Thread(target=_pipe, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=_pipe, args=(upstream, client), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    client.close()
    upstream.close()


class HostSocketRelay:
    """Listens on TCP and forwards each connection to the host broker Unix socket."""

    def __init__(self, listen_host: str, listen_port: int, unix_socket: str) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.unix_socket = unix_socket
        self._stop = threading.Event()
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.bound_port: int | None = None

    def start(self) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.listen_host, self.listen_port))
        srv.listen(64)
        srv.settimeout(0.2)
        self._server = srv
        self.bound_port = srv.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.bound_port

    def _serve(self) -> None:
        assert self._server is not None
        while not self._stop.is_set():
            try:
                client, _ = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        try:
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream.connect(self.unix_socket)
        except OSError:
            client.close()
            return
        _bridge_pair(client, upstream)

    def close(self) -> None:
        self._stop.set()
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "HostSocketRelay":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class SandboxSocketRelay:
    """Binds a local Unix socket (`0600`) and forwards each connection to a TCP host relay."""

    def __init__(
        self,
        unix_socket: str,
        connect_host: str,
        connect_port: int,
        socket_mode: int = 0o600,
    ) -> None:
        self.unix_socket = unix_socket
        self.connect_host = connect_host
        self.connect_port = connect_port
        self.socket_mode = socket_mode
        self._stop = threading.Event()
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        parent = os.path.dirname(self.unix_socket)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if os.path.exists(self.unix_socket):
            os.unlink(self.unix_socket)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.unix_socket)
        os.chmod(self.unix_socket, self.socket_mode)
        srv.listen(64)
        srv.settimeout(0.2)
        self._server = srv
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.unix_socket

    def _serve(self) -> None:
        assert self._server is not None
        while not self._stop.is_set():
            try:
                client, _ = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        try:
            upstream = socket.create_connection((self.connect_host, self.connect_port), timeout=5)
        except OSError:
            client.close()
            return
        _bridge_pair(client, upstream)

    def close(self) -> None:
        self._stop.set()
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if os.path.exists(self.unix_socket):
            try:
                os.unlink(self.unix_socket)
            except OSError:
                pass

    def __enter__(self) -> "SandboxSocketRelay":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Relay argstop broker Unix socket over TCP")
    sub = parser.add_subparsers(dest="role", required=True)

    host_p = sub.add_parser("host", help="Expose host Unix socket on a TCP listener")
    host_p.add_argument("--listen", default="127.0.0.1:18443")
    host_p.add_argument("--unix-socket", required=True)

    sb_p = sub.add_parser("sandbox", help="Bind sandbox Unix socket forwarding to host relay")
    sb_p.add_argument("--unix-socket", default="/run/argstop/approval.sock")
    sb_p.add_argument("--connect", required=True)
    sb_p.add_argument(
        "--socket-mode",
        default="0600",
        help="Octal permissions for the sandbox Unix socket (default: 0600)",
    )

    args = parser.parse_args()
    stop = threading.Event()
    if args.role == "host":
        host, port = parse_host_port(args.listen)
        with HostSocketRelay(host, port, args.unix_socket) as relay:
            print(f"host relay {host}:{relay.bound_port} -> {args.unix_socket}", flush=True)
            try:
                stop.wait()
            except KeyboardInterrupt:
                pass
    else:
        host, port = parse_host_port(args.connect)
        mode = int(args.socket_mode, 8)
        with SandboxSocketRelay(args.unix_socket, host, port, socket_mode=mode):
            print(f"sandbox relay {args.unix_socket} -> {host}:{port}", flush=True)
            try:
                stop.wait()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
