import json,sys
sys.path.insert(0,sys.argv[1])
from harness.model import TestCase,Expectation,assertion_violated
from harness.adapters.mdoc_pymdoccbor_adapter import MdocPyMdocCborAdapter as A
a=A();out={}
for c in json.load(open(sys.argv[2])):
    if c["fmt"]!="mdoc" or c["operator"] in a.skip_operators: continue
    c["expected"]=Expectation(c["expected"]);t=TestCase(**c);r=a.verify(t)
    out[t.operator if t.operator not in out else t.id]=(t.expected.value,r.decision.value,assertion_violated(r.payload,t.security_assert),bool(t.verify_params.get("use_anchor")),r.reason[:170])
print("##",a.name)
for k,v in out.items(): print(f"{k:32} want={v[0]:9} got={v[1]:7} forged={v[2]!s:5} anchor={v[3]!s:5} {v[4]}")
