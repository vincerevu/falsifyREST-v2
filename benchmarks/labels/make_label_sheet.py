import json, sys, csv, random
sys.path.insert(0,'benchmarks')
import score_strict, intent_ablation as ia
from pathlib import Path
from collections import defaultdict
gt=json.loads(score_strict.GT_PATH.read_text(encoding='utf-8')); gt=gt['rows'] if isinstance(gt,dict) else gt
src={l:'v2-dev9-r7' for l in ('mealie','nocodb','lunary')}
rows={}
for lab_dir in sorted(Path('C:/falsifyREST-runs/v2-dev9-r6').iterdir()):
    lab=lab_dir.name
    art=Path(f'C:/falsifyREST-runs/{src.get(lab,"v2-dev9-r6")}/{lab}/rep1/artifacts')
    if not (art/'results.json').exists(): continue
    R=json.loads((art/'results.json').read_text(encoding='utf-8'))
    import yaml
    cfg=ia._config(art); A=ia.load_actors(cfg)
    roles={a['name']:(a.get('role') or '?',a.get('tenant') or '-') for a in (yaml.safe_load(cfg.read_text(encoding='utf-8')).get('actors') or [])}
    labels=ia._labels(gt,lab)
    for c in R:
        m=c.get('measurements') or {}
        if c['verdict']=='VIOLATED': kind='V'
        elif c['verdict']=='REFUTED' and c['reason'].startswith('ALLOWED_INTENT_SUPPORTED'): kind='E'
        else: continue
        key=score_strict.op_key(c['operation'])
        if labels.get(key) in ('gt_bug','not_a_bug'): continue
        k=(lab,c['operation'],c['tester'])
        r=rows.setdefault(k,{'kinds':set(),'owners':set(),'cells':set(),'roles':roles})
        r['kinds'].add(kind); r['owners'].add(c.get('owner') or '?')
        for a in c.get('anchors') or []:
            if a.get('actor') and a['actor']!=c['tester'] or a.get('source') in ('LISTING_EXCLUSION','SERVER_REFUSAL'):
                r['cells'].add(f"{a.get('actor')}: {a.get('source')} trên {a.get('operation')} {tuple(a.get('statuses') or ())}")
        for x in m.get('cells',[]):
            slot,ch,st,act,actor,out=x.split(':')[0],x.split(':')[1],x.split(':')[2],x.split(':')[3],x.split(':')[4],x.split(':')[5]
            if actor in (c['tester'],): continue
            r['cells'].add(f"{actor} {act} qua {ch}: {'BỊ CHẶN' if out=='WITHHELD' else 'ĐƯỢC' if out=='SHOWN' else out}")
print(len(rows), sum('V' in r['kinds'] for r in rows.values()), sum('E' in r['kinds'] for r in rows.values()))
def who(name, roles):
    ro,te=roles.get(name,('?','-')); return f"{name} ({ro}, nhóm {te})"
out=Path('benchmarks/labels/gan-nhan-dev9.csv')
items=list(rows.items()); random.Random(7).shuffle(items); items.sort(key=lambda kv: kv[0][0])
key_out=[]
with out.open('w',encoding='utf-8-sig',newline='') as f:
    w=csv.writer(f)
    w.writerow(['stt','lab','endpoint','người thử','chủ bản ghi','người thử làm được?','người khác (đo kèm)','NHÃN (LOI / KHONG_LOI / CHUA_RO)','ghi chú'])
    for i,((lab,op,t),r) in enumerate(items,1):
        w.writerow([i,lab,op,who(t,r['roles']),'; '.join(who(o,r['roles']) for o in sorted(r['owners'])),'ĐƯỢC (2xx, lặp 2 lần)','; '.join(sorted(r['cells']))[:400],'',''])
        key_out.append({'stt':i,'lab':lab,'operation':op,'tester':t,'kinds':sorted(r['kinds'])})
Path('C:/falsifyREST-runs/label-key-dev9.json').write_text(json.dumps(key_out,ensure_ascii=False,indent=1),encoding='utf-8')
from collections import Counter
print(Counter(lab for (lab,_,_) in rows))
