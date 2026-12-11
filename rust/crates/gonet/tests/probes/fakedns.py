"""Scriptable DNS server for differential tests. argv[1]: JSON {ip: {"default": beh, "rules": {"name.|TYPE": beh}}}.
Behaviors (dict): rcode, ra(bool, default true), aa, answers [[type,data]...] (A/AAAA/CNAME/TXT),
tc_udp (UDP reply truncated, empty; TCP gives full), drop, garbage, wrong_id_first, qd2, badlen,
opt_rcode (extended rcode high bits in OPT), add_additional, tcp_close, tcp_garbage, udp_only_drop."""
import json, socket, struct, sys, threading, ipaddress
cfg = json.loads(sys.argv[1])
TYPES = {1: 'A', 28: 'AAAA', 5: 'CNAME', 16: 'TXT'}
TN = {v: k for k, v in TYPES.items()}

def enc_name(n):
    out = b''
    for l in n.rstrip('.').split('.'):
        if l:
            out += bytes([len(l)]) + l.encode()
    return out + b'\0'

def parse_q(d):
    off = 12; labels = []
    while d[off]:
        l = d[off]; labels.append(d[off+1:off+1+l].decode('latin1')); off += 1 + l
    off += 1
    qt, qc = struct.unpack('>HH', d[off:off+4])
    return '.'.join(labels) + '.', qt, qc, d[12:off+4]

def build(d, beh, tcp):
    tid = struct.unpack('>H', d[:2])[0]
    name, qt, qc, qraw = parse_q(d)
    if beh.get('garbage'):
        return [b'\x00\x01garbage']
    flags = 0x8000 | 0x0100
    if beh.get('ra', True): flags |= 0x0080
    if beh.get('aa'): flags |= 0x0400
    rcode = beh.get('rcode', 0)
    flags |= rcode & 0xF
    answers = b''; an = 0
    if not (beh.get('tc_udp') and not tcp):
        for t, data in beh.get('answers', []):
            tn = TN[t]
            if t == 'A': rd = ipaddress.IPv4Address(data).packed
            elif t == 'AAAA': rd = ipaddress.IPv6Address(data).packed
            elif t == 'CNAME': rd = enc_name(data)
            else: rd = bytes([len(data)]) + data.encode()
            rdlen = len(rd) + (40 if beh.get('badlen') else 0)
            answers += b'\xc0\x0c' + struct.pack('>HHIH', tn, 1, 60, rdlen) + rd; an += 1
    else:
        flags |= 0x0200
    qd = 2 if beh.get('qd2') else 1
    q = qraw * qd
    add = b''; ar = 0
    if 'opt_rcode' in beh:
        add += b'\x00' + struct.pack('>HHIH', 41, 1232, (beh['opt_rcode'] << 24), 0); ar += 1
    if beh.get('add_additional'):
        add += b'\xc0\x0c' + struct.pack('>HHIH', 16, 1, 60, 2) + b'\x01x'; ar += 1
    msg = struct.pack('>HHHHHH', tid, flags, qd, an, 0, ar) + q + answers + add
    out = []
    if beh.get('wrong_id_first'):
        out.append(struct.pack('>H', (tid + 1) & 0xFFFF) + msg[2:])
    out.append(msg)
    return out

def behavior(ip, d):
    s = cfg[ip]
    try:
        name, qt, _, _ = parse_q(d)
    except Exception:
        return s.get('default', {})
    return s.get('rules', {}).get(f'{name.lower()}|{TYPES.get(qt, qt)}', s.get('default', {}))

def udp(ip):
    so = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); so.bind((ip, 53))
    while True:
        d, a = so.recvfrom(4096)
        beh = behavior(ip, d)
        if beh.get('drop') or beh.get('udp_only_drop'): continue
        for m in build(d, beh, False): so.sendto(m, a)

def tcp_conn(ip, c):
    try:
        l = struct.unpack('>H', c.recv(2))[0]; d = b''
        while len(d) < l: d += c.recv(l - len(d))
        beh = behavior(ip, d)
        if beh.get('drop'): c.recv(1); return
        if beh.get('tcp_close'): return
        if beh.get('tcp_garbage'): c.sendall(b'\x00\x05abcde'); return
        m = build(d, beh, True)[-1]
        c.sendall(struct.pack('>H', len(m)) + m)
    finally:
        c.close()

def tcp(ip):
    so = socket.socket(socket.AF_INET, socket.SOCK_STREAM); so.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    so.bind((ip, 53)); so.listen(16)
    while True:
        c, _ = so.accept(); threading.Thread(target=tcp_conn, args=(ip, c), daemon=True).start()

for ip in cfg:
    threading.Thread(target=udp, args=(ip,), daemon=True).start()
    threading.Thread(target=tcp, args=(ip,), daemon=True).start()
print('ready', flush=True)
threading.Event().wait()
