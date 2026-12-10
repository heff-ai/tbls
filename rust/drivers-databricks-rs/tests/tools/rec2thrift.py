#!/usr/bin/env python3
"""Convert databricks-sql-go's recorded server responses (JSON of the generated Thrift
structs) back into Thrift binary struct bytes, using the struct tags of cli_service.go."""
import json, re, struct, base64, sys
SRC = "/root/go/pkg/mod/github.com/databricks/databricks-sql-go@v1.19.0/internal/cli_service/cli_service.go"
src = open(SRC).read()
structs = {}
for m in re.finditer(r'^type (\w+) struct \{\n(.*?)^\}', src, re.S | re.M):
    fields = {}
    for line in m.group(2).splitlines():
        fm = re.match(r'\s*(\w+)\s+(\S+)\s+`thrift:"([^",]+),(\d+)[^"]*" db:"[^"]*" json:"([^",]+)', line)
        if fm:
            fields[fm.group(5)] = (int(fm.group(4)), fm.group(2))
    structs[m.group(1)] = fields
enums = {}
for m in re.finditer(r'^\s+(T\w+?)_(\w+) (T\w+) = (-?\d+)$', src, re.M):
    enums.setdefault(m.group(3), {})[m.group(2)] = int(m.group(4))
typedefs = dict(re.findall(r'^type (T\w+) (int32|int64|int16|string|\[\]byte|float64|bool|int8)$', src, re.M))

def ttype(gt):
    gt = gt.lstrip('*')
    if gt.startswith('[]') and gt != '[]byte': return 15
    if gt.startswith('map['): return 13
    if gt in structs: return 12
    if gt in enums: return 8
    gt = typedefs.get(gt, gt)
    return {'bool':2,'int8':3,'float64':4,'int16':6,'int32':8,'int64':10,'string':11,'[]byte':11}[gt]

def enc_val(gt, v):
    gt = gt.lstrip('*')
    if gt.startswith('[]') and gt != '[]byte':
        et = gt[2:]
        out = bytes([ttype(et)]) + struct.pack('>i', len(v))
        for x in v: out += enc_val(et, x)
        return out
    if gt.startswith('map['):
        kt, vt = re.match(r'map\[(\w+)\](.+)', gt).groups()
        out = bytes([ttype(kt), ttype(vt)]) + struct.pack('>i', len(v))
        for k, x in v.items(): out += enc_val(kt, k) + enc_val(vt, x)
        return out
    if gt in structs: return enc_struct(gt, v)
    if gt in enums:
        e = enums[gt]
        return struct.pack('>i', (e[v] if v in e else e['_' + v]) if isinstance(v, str) else v)
    base = typedefs.get(gt, gt)
    if base == 'bool': return bytes([1 if v else 0])
    if base == 'int8': return struct.pack('>b', v)
    if base == 'int16': return struct.pack('>h', v)
    if base == 'int32': return struct.pack('>i', v)
    if base == 'int64': return struct.pack('>q', v)
    if base == 'float64': return struct.pack('>d', v)
    if base == '[]byte':
        b = base64.b64decode(v) if v else b''
        return struct.pack('>i', len(b)) + b
    if base == 'string':
        b = v.encode(); return struct.pack('>i', len(b)) + b
    raise ValueError(gt)

def enc_struct(name, obj):
    out = b''
    fields = structs[name]
    for k, v in obj.items():
        if v is None or k not in fields: continue
        fid, gt = fields[k]
        out += bytes([ttype(gt)]) + struct.pack('>h', fid) + enc_val(gt, v)
    return out + b'\x00'

if __name__ == '__main__':
    name, path = sys.argv[1], sys.argv[2]
    print(enc_struct(name, json.load(open(path))).hex())
