import json,sys
from scipy.stats import binomtest
m=json.load(open(sys.argv[1]))
vuln=[f"S{i:02d}" for i in (1,2,3,7,8,10,11,12,15,16,19,20,23,25,27,28,31,33,35)]
cl={s:s for s in vuln}; cl.update(S01="BOLA-get",S02="BOLA-get",S03="BOLA-get",S07="MA",S08="MA")
C=sorted(set(cl.values())); print("clusters",len(C))
det={k:{c for c in C if any(cl[s]==c and s not in v["missed"] for s in vuln)} for k,v in m.items()}
ps={}
for k,d in det.items():
    ci=binomtest(len(d),len(C)).proportion_ci(method="exact"); print(k,len(d),round(len(d)/len(C),3),round(ci.low,3),round(ci.high,3))
    if k!="full":
        b,c=len(det["full"]-d),len(d-det["full"]); ps[k]=binomtest(min(b,c),b+c).pvalue if b+c else 1.0; print("  disc",b,c,ps[k])
r=0
for i,(k,p) in enumerate(sorted(ps.items(),key=lambda x:x[1])):
    r=max(r,min(1,p*(len(ps)-i))); print("holm",k,round(r,4))
