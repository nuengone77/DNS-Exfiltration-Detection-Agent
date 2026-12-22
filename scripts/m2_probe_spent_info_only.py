# INFORMATION ONLY: spent sets. Candidate thresholds were fixed beforehand from train/val benign (V>=800; F>=10).
import sys; sys.path.insert(0,".")
import pandas as pd, numpy as np, joblib
from features.build import build_feature_frame, feature_matrix
g=pd.read_parquet("data/processed/graphtunnel_queries.parquet"); print(g.groupby(["origin_folder","label"]).agg(n=("qname","size"),uniq=("qname","nunique"),hosts=("source_host","nunique"),files=("origin_file","nunique")).to_string())
fr=joblib.load("models/rf_fs1.0_20261221_dc/model.joblib"); t=0.0588746
g["ts"]=pd.to_datetime(g.ts_utc,utc=True).astype("datetime64[ns, UTC]").astype("int64")/1e9
def ag(d,W,keys):
    d=d.assign(w=(d.ts//W).astype("int64"),L=d["sub"].str.len()).drop_duplicates(keys+["w","sub"])
    return d.groupby(keys+["w"]).agg(U=("sub","size"),V=("L","sum"),F=("f","sum")).reset_index()
def info(d,name,keys):
    d=d[d["sub"].fillna("")!=""].copy(); d["f"]=fr.predict_proba(np.asarray(feature_matrix(build_feature_frame(d[["qname"]]))))[:,1]>=t
    h=d.groupby("origin_file").ts.agg(lambda x:(x.max()-x.min())/3600).sum()
    for W in (600,3600):
        q=ag(d,W,keys); hit=(q.V>=800); hf=(q.F>=10); both=hit&hf
        nd=q.registered_domain.nunique()
        print(f"{name} W={W} hours {h:.1f} windows {len(q)} V>=800 {hit.mean():.3f} F>=10 {hf.mean():.3f} both {both.mean():.3f} | domains {nd} with V-hit {q[hit].registered_domain.nunique()} both {q[both].registered_domain.nunique()} | med V {q.V.median():.0f} p90 {q.V.quantile(.9):.0f}")
K=["source_host","registered_domain"]
info(g[(g.origin_folder=="wildcard")],"wildcard",K)
u=g[(g.label==1)&g.tool_family.isin(["tcp-over-dns","ozymandns","cobaltstrike","dns2tcp"])].copy(); u["sub"]=u["sub"].str.replace(r"\.www$","",regex=True); u["qname"]=u["sub"]+".ggy666.tk"
for f,d in u.groupby("tool_family"): info(d,f,K)
