#!/usr/bin/env python3
"""Static dependency-boundary gate; not a replacement for runtime tests or GitGuard."""
from __future__ import annotations
import ast, pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
RUNTIME={'vault','phoenix','tada_core','shared'}
FORBIDDEN={'sqlite3','aiosqlite','apsw','git','github','gitlab','openai','anthropic','omp'}

def check_file(path,owner):
    problems=[]; tree=ast.parse(path.read_text(),filename=str(path))
    for n in ast.walk(tree):
        names=[]
        if isinstance(n,ast.Import): names=[x.name.split('.')[0] for x in n.names]
        elif isinstance(n,ast.ImportFrom) and n.level==0 and n.module: names=[n.module.split('.')[0]]
        for name in names:
            if name in FORBIDDEN: problems.append(f'{path.name}:{n.lineno}: forbidden runtime dependency {name}')
            if name in RUNTIME and name not in {owner,'shared'}: problems.append(f'{path.name}:{n.lineno}: cross-runtime implementation dependency {name}')
        if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id=='subprocess':
            if any(kw.arg=='shell' and isinstance(kw.value,ast.Constant) and bool(kw.value.value) for kw in n.keywords): problems.append(f'{path.name}:{n.lineno}: shell execution in runtime')
            if n.args and isinstance(n.args[0],(ast.List,ast.Tuple)) and n.args[0].elts and isinstance(n.args[0].elts[0],ast.Constant) and n.args[0].elts[0].value in ('git','gh','omp'): problems.append(f'{path.name}:{n.lineno}: development executable in runtime')
    return problems

def main():
    problems=[]; checked=0
    for package in sorted(RUNTIME):
        files=sorted((ROOT/package).glob('*.py'))
        if not files: problems.append(f'missing runtime package {package}')
        for path in files: checked+=1; problems.extend(check_file(path,package))
    for problem in problems: print(problem,file=sys.stderr)
    print(f'Boundary gate: {checked} runtime source files, {len(problems)} findings.')
    return 1 if problems else 0
if __name__=='__main__': raise SystemExit(main())
