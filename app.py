import os,json,hmac,sqlite3,secrets,time
from datetime import date,datetime
from pathlib import Path
from flask import Flask,request,Response,jsonify,session,redirect,render_template_string
from schema import clean,facility_name
app=Flask(__name__);app.config['MAX_CONTENT_LENGTH']=2097152
DB=os.environ.get('SNAPSHOT_DB','snapshot39.sqlite3')
def auth(expected):return bool(expected) and hmac.compare_digest(request.headers.get('Authorization',''),expected)
app.secret_key=os.environ.get('SESSION_SECRET')
if not app.secret_key: raise RuntimeError('Set a stable SESSION_SECRET in Render')
app.config.update(SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict')
from datetime import timedelta
app.permanent_session_lifetime=timedelta(days=7)
def viewer():
 pw=os.environ.get('ADMIN_PASSWORD' if session.get('role')=='admin' else 'VIEW_PASSWORD','')
 return bool(pw) and hmac.compare_digest(session.get('viewer',''),hmac.digest(app.secret_key.encode(),pw.encode(),'sha256').hex())
def denied():return '',401
@app.route('/login',methods=['GET','POST'])
def login():
 if viewer() and request.method=='GET' and request.args.get('admin')!='1':return redirect('/')
 error=''
 if request.method=='POST':
  pw=os.environ.get('VIEW_PASSWORD',''); supplied=request.form.get('password',''); user=request.form.get('username','')
  if user=='admin':pw=os.environ.get('ADMIN_PASSWORD','')
  if pw and user in ('talafi','admin') and hmac.compare_digest(supplied.encode(),pw.encode()):
   session.clear();session.permanent=True;session['viewer']=hmac.digest(app.secret_key.encode(),pw.encode(),'sha256').hex();session['role']=user;return redirect('/admin' if user=='admin' else '/')
  time.sleep(1);error='بيانات الدخول غير صحيحة'
 return render_template_string("""<!doctype html><html lang=ar dir=rtl><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>TALAFI</title><style>body{font-family:Arial;background:#102b4b;color:white;display:grid;place-items:center;min-height:95vh}form{width:min(85vw,340px);display:grid;gap:16px}input,button{font:inherit;padding:14px;border-radius:8px;border:0}button{background:#00758a;color:white}</style><form method=post action=/login><h1>TALAFI</h1><p>لوحة المؤشرات التنفيذية</p><input name=username autocomplete=username placeholder='اسم المستخدم' required><input name=password type=password autocomplete=current-password placeholder='كلمة المرور' required><button>دخول</button><p>{{error}}</p></form></html>""",error=error)
@app.post('/logout')
def logout():
 session.clear();return redirect('/login')
@app.after_request
def headers(r):
 r.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",'Referrer-Policy':'no-referrer'});return r
def db():
 c=sqlite3.connect(DB);c.execute('CREATE TABLE IF NOT EXISTS dashboard (id INTEGER PRIMARY KEY, body TEXT)');c.execute('CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, body TEXT)');return c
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
 with db() as c:
  c.execute('BEGIN IMMEDIATE');old=c.execute('SELECT body FROM dashboard WHERE id=1').fetchone()
  if old and datetime.fromisoformat(json.loads(old[0])['updated'])>datetime.fromisoformat(d['updated']):return '',409
  c.execute('INSERT OR REPLACE INTO dashboard VALUES (1,?)',(body,))
 return '',204
@app.get('/api/dashboard')
def read():
 if not viewer():return denied()
 with db() as c:r=c.execute('SELECT body FROM dashboard WHERE id=1').fetchone()
 if not r:return '',404
 d=json.loads(r[0]);d['settings']=settings();return jsonify(d)
@app.get('/')
def index():
 if not viewer():return redirect('/login')
 return Response(Path(__file__).with_name('index.html').read_text(encoding='utf-8'),mimetype='text/html')

DEFAULT={'targetReport':90,'targetRca':90,'targetCapa':90,'rotation':20,'refresh':60}
def settings():
 with db() as c:r=c.execute('SELECT body FROM settings WHERE id=1').fetchone()
 return json.loads(r[0]) if r else DEFAULT.copy()
@app.route('/admin',methods=['GET','POST'])
def admin():
 if not viewer() or session.get('role')!='admin':return redirect('/login?admin=1')
 if 'csrf' not in session:session['csrf']=secrets.token_hex(32)
 error=''
 if request.method=='POST':
  if not hmac.compare_digest(request.form.get('csrf',''),session['csrf']):return '',403
  try:
   v={k:int(request.form[k]) for k in DEFAULT}
   if not all(0<=v[k]<=100 for k in ('targetReport','targetRca','targetCapa')) or not 5<=v['rotation']<=300 or not 15<=v['refresh']<=300:raise ValueError()
   with db() as c:c.execute('INSERT OR REPLACE INTO settings VALUES (1,?)',(json.dumps(v),))
   error='تم الحفظ المركزي'
  except (ValueError,KeyError):error='قيم غير صالحة'
 return render_template_string("""<!doctype html><html dir=rtl lang=ar><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><style>body{font:18px Arial;background:#102b4b;color:white;max-width:650px;margin:30px auto;padding:20px}label{display:flex;justify-content:space-between;margin:18px 0}input,button{font:inherit;padding:8px;width:100px}a{color:white}</style><h1>TALAFI | الإدارة</h1><a href='/'>العودة للعرض</a><form method=post><input type=hidden name=csrf value='{{csrf}}'>{% for k,label in labels.items() %}<label>{{label}}<input type=number name='{{k}}' value='{{v[k]}}' required></label>{% endfor %}<button>حفظ</button></form><p>{{error}}</p><p>الفترة المنشورة تحددها المزامنة المحلية؛ لا يمكن تغييرها من العرض دون بيانات مجمعة للفترة المطلوبة.</p><form action=/logout method=post><button>خروج</button></form></html>""",v=settings(),csrf=session['csrf'],error=error,labels={'targetReport':'مستهدف الإبلاغ %','targetRca':'مستهدف RCA %','targetCapa':'مستهدف CAPA %','rotation':'مدة الشاشة بالثواني','refresh':'تحديث العرض بالثواني'})
@app.get('/healthz')
def health():return 'OK',200
