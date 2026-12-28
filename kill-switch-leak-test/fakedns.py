"""Answers every DNS lookup with "no such name" on the given addresses. Used by the sandbox."""
import socket
import socketserver
import sys
import threading


def refuse(query):
    return query[:2] + b"\x81\x83" + query[4:]


class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(refuse(data), self.client_address)


class Tcp(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while data := self.request.recv(4096):
                if len(data) > 14:
                    self.request.sendall(data[:2] + refuse(data[2:]))
        except OSError:
            pass


class UdpServer(socketserver.ThreadingUDPServer):
    daemon_threads = True


class TcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


for address in sys.argv[1:]:
    for port in (53, 853):
        for base, handler in ((UdpServer, Udp), (TcpServer, Tcp)):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            server = type("Server", (base,), {"address_family": family})((address, port), handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
