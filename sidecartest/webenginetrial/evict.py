"""Takes a file out of the system's file cache, as after a restart, and says how much of it was there: evict.py <file>"""
import ctypes, mmap, os, sys

path = sys.argv[1]
size = os.path.getsize(path)
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_longlong]
page = mmap.PAGESIZE
file = os.open(path, os.O_RDONLY)
at = libc.mmap(None, size, mmap.PROT_READ, mmap.MAP_SHARED, file, 0)
if at == ctypes.c_void_p(-1).value:
    raise OSError(ctypes.get_errno(), "mmap")
pages = (size + page - 1) // page

def resident():
    there = (ctypes.c_ubyte * pages)()
    if libc.mincore(ctypes.c_void_p(at), ctypes.c_size_t(size), there) != 0:
        raise OSError(ctypes.get_errno(), "mincore")
    return sum(1 for one in there if one & 1) / pages

before = resident()
if "--look" not in sys.argv and libc.msync(ctypes.c_void_p(at), ctypes.c_size_t(size), mmap.MS_INVALIDATE if hasattr(mmap, "MS_INVALIDATE") else 2) != 0:
    raise OSError(ctypes.get_errno(), "msync")
print('{"before": %.4f, "after": %.4f}' % (before, resident()))
