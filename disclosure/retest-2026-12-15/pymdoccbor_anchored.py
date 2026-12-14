import json,sys,base64,io,contextlib,logging
sys.path.insert(0,sys.argv[1])
import importlib.metadata as md
from cryptography.x509 import load_der_x509_certificate as L
from pymdoccbor.mdoc.verifier import MdocCbor
from harness.adapters.mdoc_pymdoccbor_adapter import MdocPyMdocCborAdapter as A
errs=[]
class H(logging.Handler):
    def emit(s,r): errs.append(r.getMessage())
lg=logging.getLogger("pymdoccbor");lg.addHandler(H());lg.propagate=False
ver=md.version("pymdoccbor")
def run(blob,**k):
    errs.clear()
    with contextlib.redirect_stdout(io.StringIO()) as b:
        try:
            v=MdocCbor();v.loads(blob);ok=v.verify(**k)
        except Exception as e: return "ERROR "+type(e).__name__,str(e)
    msg=" | ".join(errs+b.getvalue().splitlines()).split("documents_invalid: ")[-1]
    return ("ACCEPT" if ok else "REJECT"),msg[:120]
cs=[c for c in json.load(open(sys.argv[2])) if c["fmt"]=="mdoc" and c["operator"] not in A.skip_operators]
anchors={c["verify_params"].get("trust_anchor_b64") for c in cs};print("##",ver,"distinct anchors in corpus:",len(anchors))
for c in cs:
    b=base64.b64decode(c["presentation"]);t=c["verify_params"].get("trust_anchor_b64")
    r=run(b,trusted_root_certs=[L(base64.b64decode(t))]) if t else ("no anchor field","")
    line=f"{c['operator']:30} want={c['expected']:9} anchored={r[0]:7} {r[1]}"
    if ver>="1.5": o=run(b,allow_untrusted_issuer=True); line+=f"\n{'':30}   opt-out={o[0]:7} {o[1]}"
    print(line)
