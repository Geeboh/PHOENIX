"""Read-only, non-authoritative module awareness. Cannot generate an executable plan.
The release authority must qualify recipes, pin exact bytes and sign a resource plan.
"""
from shared import contract as c

def inspect(raw):
    lib=c.parse(raw,c.MAX_PLAN)
    c.exact_keys(lib,('schema','state','source','region','modules','execution_authorized'))
    c.require(lib['schema']=='phoenix.module-awareness/v1' and lib['state']=='discovery-only' and lib['execution_authorized'] is False,'not a discovery-only library')
    c.require(isinstance(lib['modules'],list) and 1<=len(lib['modules'])<=c.MAX_NODES,'invalid module library')
    modules={}
    for mod in lib['modules']:
        c.exact_keys(mod,('id','feature','packages','depends_on','artifacts','legacy_evidence','missing','limitations'))
        mid=mod['id']; c.require(isinstance(mid,str) and c.ID.fullmatch(mid) and mid not in modules,'invalid or duplicate module ID')
        c.require(isinstance(mod['feature'],str) and bool(mod['feature']),'invalid feature')
        for key in ('packages','depends_on','legacy_evidence','missing','limitations'):
            c.require(isinstance(mod[key],list) and all(isinstance(x,str) for x in mod[key]),'invalid library list')
        c.require(bool(mod['missing']),'discovery-only modules must state unresolved prerequisites')
        c.require(isinstance(mod['artifacts'],list),'invalid artifacts')
        for a in mod['artifacts']:
            c.exact_keys(a,('id','identity','identity_kind','bytes'))
            c.require(isinstance(a['id'],str) and c.ID.fullmatch(a['id']),'invalid artifact ID')
            c.require(isinstance(a['identity'],str) and c.SHA.fullmatch(a['identity']),'invalid legacy identity')
            c.require(a['identity_kind'] in ('declared-sha256','legacy-semantic-identity'),'invalid identity kind')
            c.require(a['bytes'] is None or type(a['bytes']) is int and a['bytes']>=0,'invalid byte declaration')
        modules[mid]=mod
    for mid,mod in modules.items():
        c.require(all(d in modules and d!=mid for d in mod['depends_on']),'unknown module dependency')
    return {'schema':'phoenix.module-awareness-report/v1','state':'discovery-only','execution_authorized':False,'source':lib['source'],'region':lib['region'],'modules':[{'id':m['id'],'feature':m['feature'],'dependencies':m['depends_on'],'declared_artifacts':len(m['artifacts']),'unknown_sizes':sum(a['bytes'] is None for a in m['artifacts']),'missing':m['missing'],'limitations':m['limitations']} for m in modules.values()]}

def locate(raw,vault,run,budget=0):
    """Inspect one completed reference run, optionally verify a bounded set of matching pins.
    Discovery evidence only: neither authorises execution nor promotes a library to a plan."""
    import os
    from shared import references as refs
    report=inspect(raw); library=c.parse(raw,c.MAX_PLAN)
    c.require(isinstance(run,str) and refs.RUN.fullmatch(run),'invalid reference run ID')
    c.require(type(budget) is int and 0<=budget<=c.MAX_BYTES,'invalid verification budget')
    vault=c.private_dir(vault); c.private_dir(vault/'runs')
    artifacts=[(m['id'],a) for m in library['modules'] for a in m['artifacts']]
    c.require(len(artifacts)<=1024,'too many discovery artifacts')
    pins={a['identity'] for _,a in artifacts if a['identity_kind']=='declared-sha256'}
    expected={sha:set() for sha in pins}
    for _,a in artifacts:
        if a['identity'] in pins and a['identity_kind']=='declared-sha256': expected[a['identity']].add(a['bytes'])
    by_size={}
    for sha,sizes in expected.items():
        for size in sizes:
            if size is not None: by_size.setdefault(size,[]).append(sha)
    candidates={sha:[] for sha in pins}; size_candidates={sha:[] for sha in pins}
    totals={sha:{'sha_label_matches':0,'known_size_only_matches':0,'label_size_mismatches':0} for sha in pins}
    roots={}; started=False; finished=False; rows=0; MAX_PER_PIN=4
    with c.regular_open(vault/'runs'/(run+'.jsonl')) as f:
        journal_stamp=refs.stamp(os.fstat(f.fileno()))
        while line:=f.readline(65537):
            c.require(len(line)<=65536 and line.endswith(b'\n') and not finished,'invalid reference journal line')
            row=c.parse(line,65536)
            c.require(isinstance(row,dict),'invalid reference journal record')
            if not started:
                c.require(row.get('event')=='start' and row.get('run')==run and row.get('reference') is True
                          and row.get('consolidate') is False,'not a reference inventory')
                roots=row.get('root_identities')
                c.require(isinstance(roots,dict) and roots,'missing reference roots')
                for path,ident in roots.items():
                    with refs.directory(path) as fd:
                        c.require(refs.identity(os.fstat(fd))==ident and ident['dev']==vault.stat().st_dev,
                                  'reference root moved or not on Vault filesystem')
                started=True; continue
            if row.get('event')=='end':
                c.require(row.get('run')==run and row.get('state')=='complete' and row.get('entries')==rows
                          and row.get('durable_entries')==rows,'incomplete reference inventory')
                finished=True; continue
            c.require(row.get('event')=='file','unexpected reference journal record'); rows+=1
            if row.get('classification')!='data-candidate' or row.get('state') not in ('reference-candidate','verified-source-not-imported'):
                continue
            label=row.get('sha256',row.get('sha256_hint')); stamp=row.get('stamp')
            c.require(isinstance(stamp,dict) and type(stamp.get('bytes')) is int and stamp['bytes']>=0,'invalid reference file stamp')
            size=stamp['bytes']
            if label in pins:
                if None not in expected[label] and size not in expected[label]:
                    totals[label]['label_size_mismatches']+=1
                else:
                    totals[label]['sha_label_matches']+=1
                    if len(candidates[label])<MAX_PER_PIN:
                        entry={'root':row['root'],'root_identity':roots[row['root']],'relative':row['relative'],'stamp':stamp}
                        refs.validate_record(entry); candidates[label].append(entry)
            elif label is None:
                # Without an identity, only a known exact byte size can narrow the search.
                # Keep a bounded sample and never infer content identity from the size.
                for sha in by_size.get(size,()):
                    totals[sha]['known_size_only_matches']+=1
                    if len(size_candidates[sha])<MAX_PER_PIN:
                        entry={'root':row['root'],'root_identity':roots[row['root']],'relative':row['relative'],'stamp':stamp}
                        refs.validate_record(entry); size_candidates[sha].append(entry)
        c.require(refs.stamp(os.fstat(f.fileno()))==journal_stamp,'reference journal changed during scan')
    c.require(started and finished,'reference inventory missing durable completion')
    reserved=0; results={}
    for sha in sorted(pins):
        matches=candidates[sha]+size_candidates[sha]
        verified=None; failed=0; attempted=0; seen=set()
        for entry in matches:
            size=entry['stamp']['bytes']; identity=(entry['stamp']['dev'],entry['stamp']['ino'])
            if identity in seen: continue
            seen.add(identity)
            # A budget of zero always means metadata-only, including zero-byte files.
            if budget==0 or size>budget-reserved: continue
            reserved+=size; attempted+=1
            try:
                refs.verify_object(vault/'objects',{sha:entry},sha,size)
                verified=size; break
            except (OSError,ValueError): failed+=1
        results[sha]={**totals[sha],'attempted':attempted,'rejected':failed,'verified_bytes':verified,
                      'sample_limit_per_match_kind':MAX_PER_PIN,
                      'state':'content-verified-discovery-only' if verified is not None else
                              ('candidate-not-verified' if matches else 'not-located-in-reference-hints')}
    items=[]
    for mid,a in artifacts:
        row={'module':mid,'artifact':a['id'],'identity':a['identity'],'declared_bytes':a['bytes']}
        if a['identity_kind']!='declared-sha256':
            row['state']='semantic-identity-not-a-content-pin'
        else:
            row.update(results[a['identity']])
            if row['verified_bytes'] is not None and a['bytes'] not in (None,row['verified_bytes']):
                row['state']='verified-content-size-conflicts-with-declaration'; row['verified_bytes']=None
        items.append(row)
    report['vault_discovery']={'run':run,'inventory_entries':rows,'verification_budget_bytes':budget,
                               'verification_bytes_reserved':reserved,'candidate_scan_limit_per_match_kind':MAX_PER_PIN,
                               'artifacts':items,'new_payload_bytes':0,'admission_authorized':False,
                               'limitations':['matches are discovery only','absence of a hint does not prove absence of content',
                                              'known-size candidates are not content pins','no full-archive payload scan',
                                              'the verification budget reserves the full indexed size per attempt',
                                              'non-hash-named objects with unknown sizes require separate provenance']}
    return report
