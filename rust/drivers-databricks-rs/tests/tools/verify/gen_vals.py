import random, struct
random.seed(7)
L=[]
def f64(x): L.append("f64\t%016x" % struct.unpack('<Q', struct.pack('<d', x))[0])
def f64b(b): L.append("f64\t%016x" % b)
def f32b(b): L.append("f32\t%08x" % b)
special=[0.0,-0.0,1.0,-1.0,0.1,0.2,0.3,1/3,2/3,1e-6,9.999999e-7,1e-7,1e21,9.99999999999999e20,1e20,123456.0,999999.0,1e6,1e-4,1e-5,5e-324,2.2250738585072014e-308,1.7976931348623157e308,float('inf'),float('-inf'),float('nan'),100.0,1e15,1e16,1e17,123456789012345678.0,0.000123,19.99,-19.99,3.14159,2**53,2**53+1,2**63,1.5e300,-1e-300]
for x in special: f64(x)
for _ in range(20000): f64b(random.getrandbits(64))
for _ in range(5000): f64(random.uniform(-1e7,1e7))
for _ in range(5000): f64(round(random.uniform(-1000,1000), random.randint(0,6)))
for _ in range(3000): f64(10.0**random.randint(-30,30)*random.random())
for x in [0x00000000,0x80000000,0x3f800000,0x3dcccccd,0x7f7fffff,0x00000001,0x00800000,0x7f800000,0xff800000,0x7fc00000,0x358637bd,0x35800000,0x60ad78ec,0x60ad78eb]: f32b(x)
for _ in range(20000): f32b(random.getrandbits(32))
for _ in range(3000): L.append("f32\t%08x" % struct.unpack('<I', struct.pack('<f', round(random.uniform(-1e4,1e4),random.randint(0,4))))[0])
M=2**127
for v in [0,1,-1,5,-5,1999,-1999,10**38-1,-(10**38-1),M-1,-(M-1),12345678901234567890123,-1]:
    for s in [-40,-39,-38,-5,-1,0,1,2,3,10,18,20,37,38,39,40,45,50]:
        L.append(f"dec\t{v} {s}")
for _ in range(20000):
    d=random.randint(1,38); v=random.randint(-(10**d-1),10**d-1); s=random.randint(-2,d+3)
    L.append(f"dec\t{v} {s}")
for _ in range(3000):
    v=random.randint(-M+1,M-1); s=random.randint(-40,40); L.append(f"dec\t{v} {s}")
ts=["2024-02-29 07:05:09.120","2023-02-29 00:00:00","2024-01-01 00:00:00","2024-01-01 0:00:00","2024-01-01 24:00:00","2024-01-01 23:60:00","2024-01-01 23:59:60",
"2024-01-01 00:00:00.","2024-01-01 00:00:00.1234567891","2024-01-01 00:00:00.123456789123","2024-01-01 00:00:00,5","2024-01-01 00:00:00.5x","2024-01-01T00:00:00",
"2024-1-01 00:00:00","2024-01-1 00:00:00","0000-01-01 00:00:00","9999-12-31 23:59:59.999999999","-0001-01-01 00:00:00","−0044-03-15 12:00:00","+2024-01-01 00:00:00",
"2024-01-01 00:00","2024-01-01 00:00:0","2024-01-01  00:00:00","2024-01-01 00:00:00 ","2024-01-01 00:00:00Z","2024-13-01 00:00:00","2024-00-01 00:00:00","2024-01-00 00:00:00",
"2024-04-31 00:00:00","1900-02-29 00:00:00","2000-02-29 00:00:00","1969-12-31 23:59:59.000000001","2024-01-01 1:2:3","2024-01-01 01:02:03.000","2024-01-01 001:02:03",
"2024-01-01 00:00:00.0","2024-01-01 00:00:00.000000000","12024-01-01 00:00:00","2024-01-01 00:00:00.١","","-","2024-01-01 00:00:00.-1","1582-10-10 00:00:00", "0001-01-01 00:00:00"]
for t in ts:
    L.append("ts\t"+t); L.append("date\t"+t.split(" ")[0]); L.append("date\t"+t)
for _ in range(5000):
    y=random.randint(0,9999); mo=random.randint(0,13); d=random.randint(0,32); h=random.randint(0,25); mi=random.randint(0,61); s=random.randint(0,61)
    frac=random.choice(["","."+str(random.randint(0,10**random.randint(1,11)))])
    hs=random.choice([f"{h:02d}",f"{h}"])
    L.append(f"ts\t{y:04d}-{mo:02d}-{d:02d} {hs}:{mi:02d}:{s:02d}{frac}")
    L.append(f"date\t{y:04d}-{mo:02d}-{d:02d}")
for n in [0,-1,1,-1000,1500000000,-62135596800*10**9,-62135596800*10**9-1,253402300799*10**9,2**63-1,-2**63]:
    L.append(f"nanos\t{n}")
for _ in range(10000): L.append(f"nanos\t{random.randint(-2**63,2**63-1)}")
for d in [0,-1,-719162,-719163,2932896,2932897,-1000000,1000000]: L.append(f"days\t{d}")
for _ in range(3000): L.append(f"days\t{random.randint(-10**6,10**6)}")
open("vals.txt","w").write("\n".join(L)+"\n")
print(len(L))
# ties: float32 integers+fractions in [2^20, 2^24) and f64 around 2^50..2^53 with .25/.75 fractions
for _ in range(20000):
    e=random.randint(17,23); m=random.getrandbits(23)|(1<<23)
    x=m/2**(23-e); L.append("f32\t%08x" % struct.unpack('<I', struct.pack('<f', x*random.choice([1,-1])))[0])
for _ in range(20000):
    e=random.randint(45,52); m=random.getrandbits(52)|(1<<52)
    x=m/2**(52-e); f64(x*random.choice([1,-1]))
for _ in range(5000):
    f64(random.getrandbits(53)*2.0**random.randint(-1074,971))
open("vals.txt","w").write("\n".join(L)+"\n")
print(len(L))
