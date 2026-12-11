g=open('vals_go.txt').read().split('\n'); r=open('vals_rs.txt').read().split('\n')
from collections import Counter
c=Counter(); bad=[]
for a,b in zip(g,r):
    if not a: continue
    k=a.split('\t')[0]
    ga=a.split('\t',2)[2]; rb=b.split('\t',2)[2]
    if a==b: c[k,'same']+=1; continue
    if k in('f64','f32') and rb.endswith('|SKIP') and ga.split('|')[0]==rb.split('|')[0]: c[k,'same-nonfinite']+=1; continue
    if rb=='ERR' and ga!='ERR': c[k,'declined']+=1; continue
    if k=='dec' and rb.startswith('NONE|') and rb.split('|')[1]==ga.split('|')[1]: c[k,'declined']+=1; continue
    c[k,'DIFF']+=1; bad.append((a,b))
print(sorted(c.items())); print('total',sum(c.values()),'diff',len(bad))
for t in bad[:10]: print(t)
