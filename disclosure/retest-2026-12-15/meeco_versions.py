import sys,pathlib
D,N=sys.argv[1:3];sys.path.insert(0,D)
from harness.corpus.sdjwt_baseline import make_baseline,make_baseline_no_kb
from harness.corpus.sdjwt_mutations import build_corpus
from harness.corpus.sdjwt_advanced import build_advanced_corpus
from harness.model import assertion_violated as av
import harness.adapters.sdjwt_meeco_adapter as m
cs=build_corpus(make_baseline(),make_baseline_no_kb())+build_advanced_corpus()
print("cases",len(cs));vs=["1.2.4","1.3.0","1.3.1","1.3.2"];R={}
for v in vs:
    m._VERIFY_JS=pathlib.Path(N)/f"meeco-{v}"/"verify_meeco.js";a=m.SDJWTMeecoAdapter()
    for c in cs:R[c.id,v]=a.verify(c)
for c in cs:
    print(f"{c.id:42} want={c.expected.value:9} "+" ".join(f"{v}={R[c.id,v].decision.value}{'(FORGED)' if R[c.id,v].decision.value=='accept' and av(R[c.id,v].payload,c.security_assert) else ''}" for v in vs)+f"  | 1.3.2: {R[c.id,'1.3.2'].reason[:110]}")
