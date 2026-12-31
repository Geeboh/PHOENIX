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
