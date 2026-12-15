import os,json,hmac,base64,sqlite3,html,math
from flask import Flask,request,Response
app=Flask(__name__); app.config['MAX_CONTENT_LENGTH']=8192
DB=os.environ.get('SNAPSHOT_DB','snapshot.sqlite3')
labels=['إجمالي البلاغات','SE','MRE','RC','CF','الإبلاغ خلال يومين','RCA في الموعد','إغلاق CAPA','CAPA في الموعد','وسيط زمن الإبلاغ (يوم)','متوسط زمن الإبلاغ (يوم)','الإبلاغ خلال 7 أيام','قابلية المنع','التكرار — التجمع','التكرار — المنشأة']
def authorized(expected):return bool(expected) and hmac.compare_digest(request.headers.get('Authorization',''),expected)
@app.after_request
def headers(r):
 r.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",'Referrer-Policy':'no-referrer'});return r
def db():
 c=sqlite3.connect(DB);c.execute('CREATE TABLE IF NOT EXISTS snapshot (id INTEGER PRIMARY KEY, body TEXT)');return c
@app.post('/api/snapshot')
def ingest():
 token=os.environ.get('SYNC_TOKEN');
 if not token or not authorized('Bearer '+token):return '',401
 d=request.get_json(silent=True)
 if not isinstance(d,dict) or set(d)!={'period','updated','values'}:return '',400
 from datetime import date,datetime
 try:
  assert len(d['period'])==2 and all(date.fromisoformat(x).isoformat()==x for x in d['period']); assert date.fromisoformat(d['period'][0])<=date.fromisoformat(d['period'][1]); assert datetime.fromisoformat(d['updated']).tzinfo is not None
  assert len(d['values'])==len(labels) and all(x is None or (type(x) in (int,float) and math.isfinite(x) and x>=0) for x in d['values'])
 except (ValueError,TypeError,AssertionError):return '',400
 with db() as c:c.execute('INSERT OR REPLACE INTO snapshot VALUES (1,?)',(json.dumps(d),))
 return '',204
@app.get('/')
def view():
 pw=os.environ.get('VIEW_PASSWORD'); expected='Basic '+base64.b64encode(('talafi:'+pw).encode()).decode() if pw else None
 if not authorized(expected):return Response('Authentication required',401,{'WWW-Authenticate':'Basic realm="TALAFI"'})
 with db() as c: row=c.execute('SELECT body FROM snapshot WHERE id=1').fetchone()
 d=json.loads(row[0]) if row else None; cards=''
 if d:
  for i,(label,x) in enumerate(zip(labels,d['values'])):
   val='—' if x is None else str(x)+('%' if i in (5,6,7,8,11,12) else '')
   color='#00758a' if x is None or i not in (5,6,7,8) else ('#16834c' if (x>90 if i==7 else x>=90) else '#d69b15' if x>=80 else '#c43b43')
   cards+=f'<article style="border-top:4px solid {color}">{label}<strong>{val}</strong></article>'
  stamp=html.escape(' — '.join(d['period'])+' | '+d['updated'])
 else:stamp='بانتظار أول مزامنة'
 return f'''<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>TALAFI</title><style>body{{margin:0;background:#edf2f7;color:#17385d;font-family:Tahoma,Arial}}header{{background:#1c417b;color:white;padding:24px;text-align:center}}main{{max-width:1200px;margin:auto;padding:20px}}section{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px}}article{{background:white;padding:18px;border-radius:12px}}strong{{display:block;font-size:30px;margin-top:14px}}</style><header><h1>TALAFI</h1>لوحة المؤشرات التنفيذية — المخاطر السريرية وسلامة المرضى</header><main><p>{stamp}</p><section>{cards}</section><p>عرض مجمع فقط — المؤشرات الإضافية تخص SE. الشرطة تعني عدم توفر قيمة موثوقة.</p></main></html>'''
