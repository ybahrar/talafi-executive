import os,json,hmac,sqlite3,secrets,time
from datetime import date,datetime
from pathlib import Path
from flask import Flask,request,Response,jsonify,session,redirect,render_template_string
from schema import clean,facility_name
from werkzeug.security import generate_password_hash,check_password_hash
import re
app=Flask(__name__);app.config['MAX_CONTENT_LENGTH']=2097152
DB=os.environ.get('SNAPSHOT_DB','snapshot39.sqlite3')
def auth(expected):return bool(expected) and hmac.compare_digest(request.headers.get('Authorization',''),expected)
app.secret_key=os.environ.get('SESSION_SECRET')
if not app.secret_key: raise RuntimeError('Set a stable SESSION_SECRET in Render')
app.config.update(SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict')
from datetime import timedelta
app.permanent_session_lifetime=timedelta(days=7)
def viewer():
 if session.get("role")=="user":
  with db() as c:r=c.execute("SELECT enabled,version FROM users WHERE username=?",(session.get("username"),)).fetchone()
  return bool(r and r[0] and r[1]==session.get("version"))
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
  with db() as c:r=c.execute('SELECT password,enabled,version FROM users WHERE username=?',(user,)).fetchone()
  if r and r[1] and check_password_hash(r[0],supplied):
   session.clear();session.permanent=True;session.update(role='user',username=user,version=r[2])
   with db() as c:c.execute('UPDATE users SET last_login=? WHERE username=?',(datetime.now().isoformat(timespec='seconds'),user))
   return redirect('/')
  time.sleep(1);error='بيانات الدخول غير صحيحة'
 return render_template_string("""<!doctype html><html lang=ar dir=rtl><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>TALAFI</title><style>body{font-family:Arial;background:#102b4b;color:white;display:grid;place-items:center;min-height:95vh}form{width:min(85vw,340px);display:grid;gap:16px}input,button{font:inherit;padding:14px;border-radius:8px;border:0}button{background:#00758a;color:white}</style><form method=post action=/login><h1>TALAFI</h1><p>لوحة المؤشرات التنفيذية</p><input name=username autocomplete=username placeholder='اسم المستخدم' required><input name=password type=password autocomplete=current-password placeholder='كلمة المرور' required><button>دخول</button><p>{{error}}</p></form></html>""",error=error)
@app.post('/logout')
def logout():
 session.clear();return redirect('/login')
@app.after_request
def headers(r):
 r.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",'Referrer-Policy':'no-referrer'});return r
def db():
 c=sqlite3.connect(DB);c.execute('CREATE TABLE IF NOT EXISTS dashboard (id INTEGER PRIMARY KEY, body TEXT)');c.execute('CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, body TEXT)');c.execute('CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY,password TEXT NOT NULL,role TEXT NOT NULL,facility TEXT NOT NULL,enabled INTEGER NOT NULL,version TEXT NOT NULL,last_login TEXT)');return c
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
 d=json.loads(r[0]);d['settings']=settings();d['role']=session.get('role');d['facility']=''
 if session.get('role')=='user':
  with db() as c:u=c.execute('SELECT role,facility,enabled,version FROM users WHERE username=?',(session.get('username'),)).fetchone()
  if not u or not u[2] or u[3]!=session.get('version'):return denied()
  d['role']=u[0]
  if u[0]=='hospital':
   f=u[1];d['facility']=f;d['views']={k:v for k,v in d['views'].items() if json.loads(k)[0]==f}
   for v in d['views'].values():
    v['facilityOptions']=[f];v['byFacility']={k:x for k,x in v['byFacility'].items() if k==f};v['kpi36'].pop('cluster',None)
 return jsonify(d)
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
 return render_template_string("""<!doctype html><html dir=rtl lang=ar><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><style>body{font:18px Arial;background:#102b4b;color:white;max-width:650px;margin:30px auto;padding:20px}label{display:flex;justify-content:space-between;margin:18px 0}input,button{font:inherit;padding:8px;width:100px}a{color:white}</style><h1>TALAFI | الإدارة</h1><a href='/'>العودة للعرض</a> | <a href='/admin/users'>إدارة المستخدمين</a><form method=post><input type=hidden name=csrf value='{{csrf}}'>{% for k,label in labels.items() %}<label>{{label}}<input type=number name='{{k}}' value='{{v[k]}}' required></label>{% endfor %}<button>حفظ</button></form><p>{{error}}</p><p>الفترة المنشورة تحددها المزامنة المحلية؛ لا يمكن تغييرها من العرض دون بيانات مجمعة للفترة المطلوبة.</p><form action=/logout method=post><button>خروج</button></form></html>""",v=settings(),csrf=session['csrf'],error=error,labels={'targetReport':'مستهدف الإبلاغ %','targetRca':'مستهدف RCA %','targetCapa':'مستهدف CAPA %','rotation':'مدة الشاشة بالثواني','refresh':'تحديث العرض بالثواني'})
@app.get('/healthz')
def health():return 'OK',200

@app.route('/admin/users',methods=['GET','POST'])
def users():
 if not viewer() or session.get('role')!='admin':return redirect('/login?admin=1')
 if 'csrf' not in session:session['csrf']=secrets.token_hex(32)
 msg=''
 with db() as c:
  row=c.execute('SELECT body FROM dashboard WHERE id=1').fetchone()
  facilities=sorted({f for f,t in map(json.loads,json.loads(row[0])['views']) if f and not t}) if row else []
  if request.method=='POST':
   if not hmac.compare_digest(request.form.get('csrf',''),session['csrf']):return '',403
   name=request.form.get('username','').strip();action=request.form.get('action','');pw=request.form.get('password','');role=request.form.get('role','');f=request.form.get('facility','')
   try:
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,64}',name) or name.lower() in ('admin','talafi'):raise ValueError('اسم المستخدم غير صالح')
    if action=='create':
     if role not in ('hospital','executive','command') or (role=='hospital' and f not in facilities) or len(pw)<12 or len(pw)>256:raise ValueError('تحقق من الصلاحية والمنشأة وكلمة المرور (12 حرفاً على الأقل)')
     c.execute('INSERT INTO users VALUES (?,?,?,?,1,?,NULL)',(name,generate_password_hash(pw),role,f if role=='hospital' else '',secrets.token_hex(16)))
    elif action=='reset':
     if not 12<=len(pw)<=256:raise ValueError('كلمة المرور 12 حرفاً على الأقل')
     c.execute('UPDATE users SET password=?,version=? WHERE username=?',(generate_password_hash(pw),secrets.token_hex(16),name))
    elif action in ('enable','disable'):
     c.execute('UPDATE users SET enabled=?,version=? WHERE username=?',(int(action=='enable'),secrets.token_hex(16),name))
    else:raise ValueError('إجراء غير صالح')
    msg='تم الحفظ'
   except (ValueError,sqlite3.IntegrityError) as e:msg=str(e)
  rows=c.execute('SELECT username,role,facility,enabled,last_login FROM users ORDER BY username').fetchall()
 return render_template_string('''<!doctype html><html dir=rtl lang=ar><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>TALAFI | المستخدمون</title><style>body{font:16px Arial;background:#102b4b;color:white;max-width:1100px;margin:auto;padding:20px}section{background:#193a59;padding:18px;border-radius:12px;margin:16px 0}input,select,button{font:inherit;padding:9px;margin:5px;max-width:95%;border-radius:6px;border:0}button{background:#00758a;color:white}a{color:#bce9ff}table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #567} .scroll{overflow:auto}</style><h1>TALAFI | إدارة المستخدمين</h1><a href=/admin>الإعدادات</a> | <a href=/>العرض</a><section><h2>إنشاء حساب</h2><form method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=action value=create><input name=username placeholder="اسم المستخدم" required><input name=password type=password minlength=12 required placeholder="كلمة مرور"><select name=role><option value=hospital>مستشفى</option><option value=executive>قيادي</option><option value=command>مركز القيادة</option></select><select name=facility><option value="">اختر المنشأة</option>{% for f in facilities %}<option>{{f}}</option>{% endfor %}</select><button>إنشاء</button></form><p>{{msg}}</p></section><section class=scroll><h2>الحسابات</h2><table><tr><th>المستخدم</th><th>الصلاحية</th><th>المنشأة</th><th>آخر دخول (وقت الخادم)</th><th>الإجراءات</th></tr>{% for u,r,f,e,l in rows %}<tr><td>{{u}}</td><td>{{r}}</td><td>{{f}}{% if f %}<br><a href="{{url_for('hospital_link',facility=f)}}">رابط المنشأة</a>{% endif %}</td><td>{{l or '—'}}</td><td><form method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=username value="{{u}}"><button name=action value="{{'disable' if e else 'enable'}}">{{'تعطيل' if e else 'تفعيل'}}</button><input name=password type=password placeholder="كلمة مرور جديدة"><button name=action value=reset>إعادة تعيين</button></form></td></tr>{% endfor %}</table></section></html>''',csrf=session['csrf'],facilities=facilities,rows=rows,msg=msg)
@app.get('/hospital')
def hospital_link():
 if not viewer():return redirect('/login')
 if session.get('role')=='user':
  with db() as c:u=c.execute('SELECT role,facility FROM users WHERE username=?',(session.get('username'),)).fetchone()
  if u and u[0]=='hospital' and u[1]!=request.args.get('facility'):return '',403
 return redirect('/')
