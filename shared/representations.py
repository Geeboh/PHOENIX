"""Representation-neutral logical block reads. Encodings never grant trust or cleanup authority."""
from __future__ import annotations
import os, stat, zlib
from pathlib import Path
from shared import contract as c, references as refs

# A bounded independently signed block; large resources use recursive concat nodes.
MAX_BLOCK = 4 * 1024 * 1024
MAX_ENCODED = MAX_BLOCK + 65536
CODECS = {'raw': lambda data, size: data, 'zlib': None}


def decode_zlib(data, size):
    decoder = zlib.decompressobj()
    out = decoder.decompress(data, size + 1)
    c.require(len(out) == size and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
              'invalid or oversized zlib block')
    return out

CODECS['zlib'] = decode_zlib


def pin(sha, size):
    c.require(isinstance(sha, str) and c.SHA.fullmatch(sha) and type(size) is int and 0 <= size <= MAX_BLOCK,
              'invalid bounded block pin')


def read_block(sha, size, *, raw=None, encoded=None, reference=None, offset=0, length=None):
    """Return only verified bytes, including for range reads. No unverified prefix escapes."""
    pin(sha, size)
    if length is None: length = size - offset
    c.require(type(offset) is int and type(length) is int and 0 <= offset <= size and 0 <= length <= size-offset,
              'invalid logical range')
    failures = []
    candidates = []
    if reference is not None:
        def read_reference():
            with refs.open_reference(reference) as f: return f.read(size+1)
        candidates.append(('reference', read_reference))
    if raw is not None:
        candidates.append(('raw', lambda: c.small(Path(raw)/sha, size)))
    if encoded is not None:
        for codec, decode in CODECS.items():
            def read_encoded(codec=codec, decode=decode):
                # A flat owner-controlled directory: no metadata-directed paths or code.
                return decode(c.small(Path(encoded)/(sha+'.'+codec), MAX_ENCODED), size)
            candidates.append((codec, read_encoded))
    for label, get in candidates:
        try:
            data = get()
            c.require(len(data) == size and c.digest(data) == sha, 'logical block differs from pin')
            return data[offset:offset+length]
        except (OSError, ValueError, zlib.error) as exc:
            failures.append(label+': '+type(exc).__name__)
    raise c.ContractError('no verified block representation ('+', '.join(failures)+')')


def encode_block(source, directory, sha, size, codec, free_floor, max_bytes):
    """Publish an additional representation non-destructively, retaining the original."""
    import shutil
    pin(sha,size)
    c.require(codec in CODECS and type(free_floor) is int and free_floor>=0 and type(max_bytes) is int and max_bytes>0,
              'invalid encoding policy')
    directory=c.private_dir(directory); source=Path(source)
    data=c.small(source,size); c.require(len(data)==size and c.digest(data)==sha,'source differs from pin')
    stored=data if codec=='raw' else zlib.compress(data)
    dst=directory/(sha+'.'+codec)
    if dst.exists() or dst.is_symlink():
        existing=CODECS[codec](c.small(dst,MAX_ENCODED),size)
        c.require(len(existing)==size and c.digest(existing)==sha,'existing representation corrupt')
        with c.regular_open(dst) as f: os.fsync(f.fileno())
        c.fsync_dir(directory); return dst
    # Caller owns exclusive Vault lease. All files (including stale stages) count.
    used=0
    for entry in directory.iterdir():
        st=entry.lstat(); c.require(stat.S_ISREG(st.st_mode),'non-regular representation entry'); used+=st.st_size
    c.require(used+len(stored)<=max_bytes and shutil.disk_usage(directory).free>=free_floor+len(stored)+65536,'representation capacity exceeded')
    c.require(CODECS[codec](stored,size)==data,'encoding roundtrip failed')
    c.atomic_bytes(dst,stored,0o400); return dst
