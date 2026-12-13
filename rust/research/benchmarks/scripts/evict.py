#!/usr/bin/env python3
"""evict.py [--check] FILE...: drop FILE's pages from the page cache (posix_fadvise DONTNEED);
--check prints the resident fraction (mincore) before and after."""
import ctypes, mmap, os, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]

def resident(path):
    size = os.path.getsize(path)
    fd = os.open(path, os.O_RDONLY)
    try:
        addr = libc.mmap(None, size, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
        pages = (size + mmap.PAGESIZE - 1) // mmap.PAGESIZE
        vec = (ctypes.c_ubyte * pages)()
        r = libc.mincore(addr, size, vec)
        libc.munmap(addr, size)
        return sum(v & 1 for v in vec) / pages if r == 0 else float("nan")
    finally:
        os.close(fd)

check = sys.argv[1] == "--check"
for p in sys.argv[2 if check else 1:]:
    before = resident(p) if check else None
    fd = os.open(p, os.O_RDONLY)
    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    os.close(fd)
    if check:
        print(f"{p}: resident before {before:.1%}, after {resident(p):.1%}")
