# connectproxy.py <port> <logfile> [status]: minimal HTTP CONNECT proxy logging request heads.
import socket,threading,sys
port=int(sys.argv[1]); log=sys.argv[2]; status=sys.argv[3] if len(sys.argv)>3 else "200"
def pipe(a,b):
    try:
        while True:
            d=a.recv(65536)
            if not d: break
            b.sendall(d)
    except Exception: pass
    finally:
        try: b.shutdown(socket.SHUT_WR)
        except Exception: pass
def handle(c):
    head=b""
    while b"\r\n\r\n" not in head:
        d=c.recv(1)
        if not d: return
        head+=d
    open(log,"ab").write(head)
    if status!="200":
        c.sendall(f"HTTP/1.1 {status} Nope\r\nContent-Length: 0\r\n\r\n".encode()); c.close(); return
    host,p=head.split(b" ")[1].decode().rsplit(":",1)
    u=socket.create_connection((host,int(p)))
    c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    threading.Thread(target=pipe,args=(c,u),daemon=True).start()
    pipe(u,c)
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",port)); s.listen(50)
while True:
    c,_=s.accept(); threading.Thread(target=handle,args=(c,),daemon=True).start()
