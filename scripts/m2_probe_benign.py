# Exploration on TRAIN + VAL domains only (no test, test_unknown, wildcard).
import sys; sys.path.insert(0,".")
import numpy as np, pandas as pd, joblib
from pathlib import Path
from ml import train as T
from common.domain import split_qname
t=0.0588746; p={'n_estimators':200,'max_features':'sqrt','max_depth':6,'min_samples_leaf':20,'class_weight':'balanced_subsample'}
meta,X=T.load_pool(Path("data/processed/split_assignments_dc.parquet")); X=np.asarray(X)
tr=(meta.split=="train").to_numpy(); mt=meta[tr].reset_index(drop=True); Xt=X[tr]; y=mt.label.to_numpy()
s=np.zeros(len(meta)); o=np.zeros(len(mt))
for a,b,f in T.cv_folds(mt): o[b]=T.make_rf(p).fit(Xt[a],y[a]).predict_proba(Xt[b])[:,1]
s[tr]=o; s[~tr]=joblib.load("models/rf_fs1.0_20261221_dc/model.joblib").predict_proba(X[~tr])[:,1]
meta["s"]=s
score=dict(zip(meta.qname_orig,meta.s))
allw=pd.read_parquet("data/processed/split_assignments_dc.parquet",columns=["group","split","label","registered_domain","source"])
testdom=set(allw[(allw.split=="test")].registered_domain)
ev=pd.read_csv("data/processed/csv/lab_benign_events.csv"); ev=ev[ev["round"]!="outside_session"].copy()
ev["ts"]=pd.to_datetime(ev.utc_time,utc=True,format="ISO8601").astype("datetime64[ns, UTC]").astype("int64")/1e9
print("rounds",ev["round"].nunique(),"events",len(ev)); 
hrs=sum((g.ts.max()-g.ts.min())/3600 for _,g in ev.groupby("round")); print("session hours",round(hrs,2))
u=pd.Series(ev.query_name.dropna().unique()); m={}
for q in u:
    try:
        r=split_qname(q); m[q]=(r.registered_domain,r.sub)
    except Exception: pass
ex=next(iter(m.items())); print("split example types",type(ex[1][0]),ex[1][0] is not None)
ev=ev[ev.query_name.isin(m)]; ev["rd"]=ev.query_name.map(lambda q:m[q][0]); ev["sub"]=ev.query_name.map(lambda q:m[q][1])
# order guard: registered domain contains a dot and qname endswith it
okk=[q.lower().rstrip(".").endswith(str(v[0])) for q,v in m.items()]; print("rd suffix ok",np.mean(okk))
n=len(ev); ev=ev[~ev.rd.isin(testdom)&(ev["sub"].fillna("")!="")]; print("kept events",len(ev),"of",n,"domains",ev.rd.nunique())
ev["qn"]=ev.query_name.str.lower().str.rstrip("."); ev["s"]=ev.qn.map(score); print("unscored share (www etc)",ev.s.isna().mean(), "non-www unscored",(ev.s.isna()&(ev["sub"]!="www")).mean()); ev["s"]=ev.s.fillna(0)
g=pd.read_parquet("data/processed/graphtunnel_queries.parquet",columns=["qname","sub","label","role","tool_family","source_host","ts_utc","registered_domain"])
g=g[(g.label==1)&g.tool_family.isin(["DNS-shell","dnscat2","iodine","tuns"])&(g.role=="train_val")].copy()
g["ts"]=pd.to_datetime(g.ts_utc,utc=True).astype("datetime64[ns, UTC]").astype("int64")/1e9; g["sub"]=g["sub"].str.replace(r"\.www$","",regex=True); g=g[g["sub"]!=""]
def agg(d,keys,W):
    d=d.assign(w=(d.ts//W).astype("int64")).drop_duplicates(keys+["w","sub"]); d["L"]=d["sub"].str.len()
    return d.groupby(keys+["w"]).agg(U=("sub","size"),V=("L","sum"),F=("s",lambda x:(x>=t).sum()) if "s" in d else ("L","size")).reset_index()
for W in (60,600,3600):
    b=agg(ev,["rd"],W); print(f"\n== W={W}s benign windows {len(b)}")
    print(b[["U","V","F"]].quantile([.5,.9,.99,.999,1]).round(1).to_string())
    for K in (1,2,3,5,10,20): print(f" F>={K}: windows/hour {(b.F>=K).sum()/hrs:.2f} domains {b[b.F>=K].rd.nunique()}",end=";")
    print()
    for B in (100,200,400,800,1600,3200): print(f" V>={B}: windows/hour {(b.V>=B).sum()/hrs:.2f} domains {b[b.V>=B].rd.nunique()}",end=";")
    print()
    print(" top V domains hits:",len(b[b.V>=400].rd.unique()))
    q=agg(g,["tool_family"],W); print(q.groupby("tool_family")[["U","V"]].quantile([.1,.5]).unstack().round(0).to_string(), q.tool_family.value_counts().to_dict())
print("\n== who are the heavy benign domains (600s)")
b=agg(ev,["rd"],600); top=b.sort_values("V",ascending=False).drop_duplicates("rd").head(12); print(top[["rd","U","V","F"]].to_string())
top=b.sort_values("F",ascending=False).drop_duplicates("rd").head(12); print(top[["rd","U","V","F"]].to_string())
v=ev[ev["sub"].str.len()>0]; print("per-query flagged events/hour",(v.s>=t).sum()/hrs,"distinct",v[v.s>=t].qn.nunique())
