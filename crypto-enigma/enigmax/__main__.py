"""Command line: keygen, listen, connect."""
import argparse, socket, sys, threading
from . import rsa, transport
from .handshake import Client, Server

def chat(sock, session, show):
    def receive():
        try:
            while True:
                text = session.open(transport.recv(sock)).decode(errors="replace")
                if show:
                    print("[rotor start", session.last_positions, "]")
                print("peer>", text)
        except (ValueError, OSError) as e:
            print("session closed:", e)
        finally:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    threading.Thread(target=receive, daemon=True).start()
    print("secure session ready; type messages, Ctrl+C to quit")
    for line in sys.stdin:
        transport.send(sock, session.seal(line.rstrip("\n").encode()))
        if show:
            print("[rotor start", session.last_positions, "]")

def main():
    ap = argparse.ArgumentParser(prog="enigmax")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").add_argument("--name", required=True)
    for cmd in ("listen", "connect"):
        p = sub.add_parser(cmd)
        p.add_argument("--key", required=True, help="my private key")
        p.add_argument("--peer", required=True, help="peer's verified public key")
        p.add_argument("--host", default="127.0.0.1")
        p.add_argument("--port", type=int, default=5000)
        p.add_argument("--show-rotors", action="store_true")
    a = ap.parse_args()
    if a.cmd == "keygen":
        public, private = rsa.generate()
        rsa.save(public, a.name + ".pub")
        rsa.save(private, a.name + ".key", private=True)
        print("fingerprint:", rsa.fingerprint(public))
        return
    me, peer = rsa.load(a.key), rsa.load(a.peer)
    print("peer fingerprint:", rsa.fingerprint(peer))
    if a.cmd == "listen":
        with socket.create_server((a.host, a.port)) as srv:
            sock, _ = srv.accept()
        hs = Server(me, peer)
        transport.send(sock, hs.reply(transport.recv(sock)))
        session = hs.confirm(transport.recv(sock))
    else:
        sock = socket.create_connection((a.host, a.port))
        hs = Client(me, peer)
        transport.send(sock, hs.hello())
        m3, session = hs.finish(transport.recv(sock))
        transport.send(sock, m3)
    with sock:
        chat(sock, session, a.show_rotors)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (ValueError, OSError) as e:
        sys.exit(f"error: {e}")
