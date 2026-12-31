"""Explicit, read-only candidate file ranges; signed leaf pins decide acceptance."""
from pathlib import Path
from collections import defaultdict
from shared import contract as c, block_layout
import os

MAX_SOURCES=8
MAX_LOCATORS_PER_HASH=32


class RangeSources:
    def __init__(self, specs, nodes, store):
        c.require(len(specs)<=MAX_SOURCES,'too many range sources')
        self.locators=defaultdict(list)
        store=Path(store).resolve()
        quota=MAX_LOCATORS_PER_HASH//max(1,len(specs))
        for spec in specs:
            per_hash=defaultdict(int)
            ident,sep,path=spec.partition('=')
            c.require(sep and path and ident in nodes and nodes[ident]['role']=='resource',
                      'range source must be signed resource-id=path')
            path=Path(path).absolute()
            c.require(path.resolve()!=store and store not in path.resolve().parents,'range source overlaps private store')
            for offset,n in block_layout.leaves(nodes[ident],nodes):
                if n['kind']!='source': continue
                loc=(path,offset)
                known=self.locators[n['sha256']]
                if loc not in known and per_hash[n['sha256']]<quota:
                    known.append(loc); per_hash[n['sha256']]+=1

    def read(self, node):
        for path,offset in self.locators.get(node['sha256'],()):
            try:
                with c.regular_open(path) as file:
                    data=os.pread(file.fileno(),node['bytes'],offset)
                c.require(len(data)==node['bytes'] and c.digest(data)==node['sha256'],'candidate file range differs from signed leaf')
                return data
            except (OSError,ValueError): continue
        raise c.ContractError('no verified candidate file range')
