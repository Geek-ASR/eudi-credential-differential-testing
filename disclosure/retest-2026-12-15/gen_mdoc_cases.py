import json,sys
sys.path.insert(0,sys.argv[1])
from harness.corpus.mdoc_baseline import make_mdoc_baseline
from harness.corpus.mdoc_mutations import build_mdoc_corpus
from harness.corpus.mdoc_devresp import build_devresp_corpus
b=make_mdoc_baseline()
json.dump([c.to_json() for c in build_mdoc_corpus(b)+build_devresp_corpus(b)],open(sys.argv[2],"w"))
