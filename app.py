import os,json,hmac,sqlite3,secrets,time
from datetime import date,datetime
from pathlib import Path
from flask import Flask,request,Response,jsonify,session,redirect,render_template_string
from schema import clean,facility_name
app=Flask(__name__);app.config['MAX_CONTENT_LENGTH']=2097152
DB=os.environ.get('SNAPSHOT_DB','snapshot39.sqlite3')
def auth(expected):return bool(expected) and hmac.compare_digest(request.headers.get('Authorization',''),expected)
app.secret_key=os.environ.get('SESSION_SECRET') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict')
from datetime import timedelta
app.permanent_session_lifetime=timedelta(days=7)
def viewer():
 pw=os.environ.get('VIEW_PASSWORD','')
 return bool(pw) and hmac.compare_digest(session.get('viewer',''),hmac.digest(app.secret_key.encode(),pw.encode(),'sha256').hex())
def denied():return '',401
@app.route('/login',methods=['GET','POST'])
def login():
 if viewer():return redirect('/')
 error=''
 if request.method=='POST':
  pw=os.environ.get('VIEW_PASSWORD',''); supplied=request.form.get('password',''); user=request.form.get('username','')
  if pw and hmac.compare_digest(user.encode(),b'talafi') and hmac.compare_digest(supplied.encode(),pw.encode()):
   session.clear();session.permanent=True;session['viewer']=hmac.digest(app.secret_key.encode(),pw.encode(),'sha256').hex();return redirect('/')
  time.sleep(1);error='بيانات الدخول غير صحيحة'
 return render_template_string("""<!doctype html><html lang=ar dir=rtl><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>TALAFI</title><style>body{font-family:Arial;background:#102b4b;color:white;display:grid;place-items:center;min-height:95vh}form{width:min(85vw,340px);display:grid;gap:16px}input,button{font:inherit;padding:14px;border-radius:8px;border:0}button{background:#00758a;color:white}</style><form method=post action=/login><h1>TALAFI</h1><p>لوحة المؤشرات التنفيذية</p><input name=username autocomplete=username placeholder='اسم المستخدم' required><input name=password type=password autocomplete=current-password placeholder='كلمة المرور' required><button>دخول</button><p>{{error}}</p></form></html>""",error=error)
@app.post('/logout')
def logout():
 session.clear();return redirect('/login')
@app.after_request
def headers(r):
 r.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",'Referrer-Policy':'no-referrer'});return r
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
   f,t=json.loads(k);assert (f=='' or facility_name(f)) and t in ['','SE','MRE'];views[json.dumps([f,t],separators=(',',':'))]=clean(v)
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
 if not viewer():return redirect('/login')
 return Response(Path(__file__).with_name('index.html').read_text(encoding='utf-8'),mimetype='text/html')
