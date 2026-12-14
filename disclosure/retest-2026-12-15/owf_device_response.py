import sys,json,base64,subprocess,cbor2,copy
D,N,f=sys.argv[1:4];sys.path.insert(0,D)
from harness.corpus.mdoc_devresp import device_jwk,rogue_jwk
c=[x for x in json.load(open(f)) if x["operator"]=="valid_baseline"][0]
def mk(dt=None):
    t=cbor2.loads(base64.b64decode(c["presentation"]));d=t["documents"][0]
    d["deviceSigned"]={"nameSpaces":cbor2.CBORTag(24,cbor2.dumps({})),"deviceAuth":{"deviceSignature":[cbor2.dumps({1:-7}),{},None,b"\xa5"*64]}}
    if dt:d["docType"]=dt
    return base64.b64encode(cbor2.dumps(t)).decode()
docs={"valid":mk(),"fake-docType(device-signed)":mk("org.attacker.fake.1")}
for v in("0.7.0","0.8.0","0.11.0"):
  for lab,k in(("device key",device_jwk()),("WRONG device key",rogue_jwk())):
    r=subprocess.run(["node",f"{N}/owf-{v}/pres.mjs"],input=json.dumps(dict(root=c["verify_params"]["trust_anchor_b64"],device_jwk=k,docs=docs)),capture_output=True,text=True)
    print(f"## {v} / signed with {lab}\n{r.stdout}{r.stderr[-600:]}")
