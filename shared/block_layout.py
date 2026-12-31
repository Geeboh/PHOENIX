"""Bounded logical offsets from an already validated signed concat DAG."""
from shared import contract as c, representations as rep

MAX_VISITS = 100_000
MAX_LEAVES = 10_000
MAX_RESOURCE_BYTES = 256 * 1024 * 1024


def leaves(node, nodes, *, max_visits=MAX_VISITS, max_leaves=MAX_LEAVES):
    c.require(node['kind']=='concat' and 0 < node['bytes'] <= MAX_RESOURCE_BYTES,
              'resource needs bounded signed concat map')
    stack=[node['id']]
    visits=offset=count=0
    while stack:
        entry=nodes[stack.pop()]
        visits+=1
        c.require(visits<=max_visits,'block graph expansion limit')
        if entry['kind']=='concat':
            c.require(len(stack)+len(entry['deps'])<=max_visits,'block graph stack limit')
            stack.extend(reversed(entry['deps']))
            continue
        size=entry['bytes']; count+=1
        c.require(0<size<=rep.MAX_BLOCK and count<=max_leaves,'leaf size or count outside block map scope')
        c.require(offset+size<=node['bytes'],'block map exceeds resource')
        yield offset,entry
        offset+=size
    c.require(offset==node['bytes'],'block map length differs from resource')
