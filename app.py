import os,json,hmac,base64,sqlite3
from datetime import date,datetime
from pathlib import Path
from flask import Flask,request,Response,jsonify
from schema import clean,FAC
app=Flask(__name__);app.config['MAX_CONTENT_LENGTH']=512000
DB=os.environ.get('SNAPSHOT_DB','snapshot39.sqlite3')
def auth(expected):return bool(expected) and hmac.compare_digest(request.headers.get('Authorization',''),expected)
def viewer():
 pw=os.environ.get('VIEW_PASSWORD');return auth('Basic '+base64.b64encode(('talafi:'+pw).encode()).decode() if pw else None)
def denied():return Response('Authentication required',401,{'WWW-Authenticate':'Basic realm="TALAFI"'})
@app.after_request
def headers(r):
 r.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",'Referrer-Policy':'no-referrer'});return r
def db():
 c=sqlite3.connect(DB);c.execute('CREATE TABLE IF NOT EXISTS dashboard (id INTEGER PRIMARY KEY, body TEXT)');return c
@app.post('/api/dashboard')
def ingest():
 token=os.environ.get('SYNC_TOKEN')
 if not token or not auth('Bearer '+token):return '',401
 try:
  d=request.get_json();p=d['period'];assert len(p)==2 and date.fromisoformat(p[0])<=date.fromisoformat(p[1]);assert datetime.fromisoformat(d['updated']).tzinfo
  views={}
  for k,v in d['views'].items():
   f,t=json.loads(k);assert f in ['']+FAC and t in ['','SE','MRE'];views[json.dumps([f,t],separators=(',',':'))]=clean(v)
  assert views['["",""]']['complete'];body=json.dumps(dict(period=p,updated=d['updated'],views=views),allow_nan=False)
 except (ValueError,TypeError,KeyError,AssertionError,AttributeError):return '',400
 with db() as c:c.execute('INSERT OR REPLACE INTO dashboard VALUES (1,?)',(body,))
 return '',204
@app.get('/api/dashboard')
def read():
 if not viewer():return denied()
 with db() as c:r=c.execute('SELECT body FROM dashboard WHERE id=1').fetchone()
 return Response(r[0],mimetype='application/json') if r else ('',404)
@app.get('/')
def index():
 if not viewer():return denied()
 return Response(Path(__file__).with_name('index.html').read_text(encoding='utf-8'),mimetype='text/html')
