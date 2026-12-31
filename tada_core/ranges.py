"""Bounded HTTP range admission over independently verified signed concat leaves."""
from __future__ import annotations
import bisect
import hashlib
import re
from shared import contract as c, references as refs, representations as rep, block_layout

MAX_RANGE = rep.MAX_BLOCK
MAX_LARGE_BYTES = block_layout.MAX_RESOURCE_BYTES
RANGE = re.compile(r'bytes=([0-9]{1,16})-([0-9]{1,16})\Z', re.ASCII)


def parse_range(value, size):
    """Only explicit, single, closed ranges. No implicit whole-large transfer."""
    match = RANGE.fullmatch(value or '')
    c.require(match is not None, 'explicit closed byte range required')
    start, end = map(int, match.groups())
    c.require(0 <= start <= end < size and end - start + 1 <= MAX_RANGE,
              'range outside resource or response limit')
    return start, end + 1


class BlockMap:
    """Immutable in-memory map made from an already validated signed plan.

    Prove the concatenated leaf stream has the exact resource digest before exposing
    any range; each touched leaf is independently verified again on every read.
    """
    def __init__(self, node, nodes, objects, references):
        c.require(node['kind'] == 'concat' and c.MAX_JSON < node['bytes'] <= MAX_LARGE_BYTES,
                  'large resource needs bounded signed concat map')
        self.size = node['bytes']
        self.objects = objects
        self.references = references
        entries = []
        ends = []
        offset = 0
        digest = hashlib.sha256()
        for origin,entry in block_layout.leaves(node,nodes):
            size=entry['bytes']; sha=entry['sha256']
            offset=origin+size
            data=refs.small_object(objects,references,sha,size,rep.MAX_BLOCK)
            digest.update(data)
            entries.append((sha,size))
            ends.append(offset)
        c.require(offset == self.size and digest.hexdigest() == node['sha256'],
                  'block map differs from signed resource identity')
        self.entries = tuple(entries)
        self.ends = tuple(ends)

    def read(self, start, stop):
        c.require(type(start) is int and type(stop) is int and
                  0 <= start < stop <= self.size and stop-start <= MAX_RANGE,
                  'invalid bounded range')
        output = bytearray()
        index = bisect.bisect_right(self.ends, start)
        while start < stop:
            sha, size = self.entries[index]
            origin = self.ends[index] - size
            data = refs.small_object(self.objects, self.references, sha, size, rep.MAX_BLOCK)
            end = min(stop, self.ends[index])
            output.extend(memoryview(data)[start-origin:end-origin])
            start = end
            index += 1
        return bytes(output)


def maps_for(nodes, objects, references):
    resources = [n for n in nodes.values() if n['role'] == 'resource' and n['bytes'] > c.MAX_JSON]
    c.require(sum(n['bytes'] for n in resources) <= MAX_LARGE_BYTES,
              'large-resource qualification budget exceeded')
    return {n['id']: BlockMap(n, nodes, objects, references) for n in resources}
