import os, sqlite3, secrets, hashlib, time, hmac, json, threading, smtplib, ssl, io, warnings, gzip
from email.message import EmailMessage
from email.utils import parseaddr
from PIL import Image, ImageOps, UnidentifiedImageError
from datetime import datetime, timedelta, date, time as clock_time
from zoneinfo import ZoneInfo
from functools import wraps
from urllib.parse import urlsplit
from flask import Flask, request, jsonify, send_from_directory, g, make_response
from security import hash_password, verify_password, password_needs_rehash, encrypt_discord, decrypt_discord

ROOT=os.path.dirname(os.path.abspath(__file__))
DB=os.environ.get('RIFT_DB',os.path.join(ROOT,'rift.sqlite3'))
app=Flask(__name__,static_folder=None)
ROLES=['Топ','Лес','Мид','АДК','Поддержка']
RANKS=['Не указан','Железо','Бронза','Серебро','Золото','Платина','Изумруд','Алмаз','Мастер','Грандмастер','Претендент']
LIMIT={}
def db():
 if 'db' not in g:
  g.db=sqlite3.connect(DB,timeout=10);g.db.row_factory=sqlite3.Row;g.db.execute('PRAGMA foreign_keys=ON')
 return g.db
@app.teardown_appcontext
def close(e):
 if 'db' in g:g.db.close()
def init():
 with app.app_context():
  db().executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE COLLATE NOCASE, passhash TEXT NOT NULL, display_name TEXT NOT NULL, discord_enc TEXT, rank TEXT NOT NULL DEFAULT 'Не указан', lp INTEGER NOT NULL DEFAULT 0, main_role TEXT, alt1 TEXT, alt2 TEXT, is_admin INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf TEXT NOT NULL, expires INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS bookings(id INTEGER PRIMARY KEY, slot INTEGER NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, created INTEGER NOT NULL, UNIQUE(slot,user_id)); CREATE TABLE IF NOT EXISTS team_results(slot INTEGER PRIMARY KEY, result TEXT NOT NULL, selected TEXT, created INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS balance_jobs(slot INTEGER PRIMARY KEY); CREATE TABLE IF NOT EXISTS games(id INTEGER PRIMARY KEY, starts INTEGER NOT NULL, original_start INTEGER, ever_formed INTEGER NOT NULL DEFAULT 0); CREATE INDEX IF NOT EXISTS games_start_idx ON games(starts); CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, slot INTEGER, title TEXT NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL, read INTEGER NOT NULL DEFAULT 0); CREATE INDEX IF NOT EXISTS notifications_user_idx ON notifications(user_id,read,created); CREATE TABLE IF NOT EXISTS email_tokens(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, email_enc TEXT, expires INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, user_id INTEGER REFERENCES users(id), claim_enc TEXT, contact_enc TEXT, body_enc TEXT NOT NULL, created INTEGER NOT NULL, read INTEGER NOT NULL DEFAULT 0);''');
  db().execute('CREATE TABLE IF NOT EXISTS admin_audit(id INTEGER PRIMARY KEY, actor_id INTEGER NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, created INTEGER NOT NULL)')
  db().execute('INSERT OR IGNORE INTO games(id,starts) SELECT DISTINCT slot,slot FROM bookings WHERE slot < 10000000000')
  db().execute('INSERT OR IGNORE INTO games(id,starts,ever_formed) SELECT slot,slot,1 FROM team_results WHERE slot < 10000000000')
  db().execute('UPDATE games SET ever_formed=1 WHERE id IN (SELECT slot FROM team_results)')
  if 'weight_override' not in {r['name'] for r in db().execute('PRAGMA table_info(users)')}:
   db().execute('ALTER TABLE users ADD COLUMN weight_override TEXT')
  columns={r['name'] for r in db().execute('PRAGMA table_info(users)')}
  if 'email_enc' not in columns:db().execute('ALTER TABLE users ADD COLUMN email_enc TEXT')
  if 'avatar_blob' not in columns:db().execute('ALTER TABLE users ADD COLUMN avatar_blob BLOB')
  db().commit()
def error(message,status=400):return jsonify(error=message),status
@app.before_request
def security():
 if request.is_json and request.content_length is not None and request.content_length>16*1024:return error('Запрос слишком большой.',413)
 if request.method in ('POST','PUT','PATCH','DELETE'):
  origin=request.headers.get('Origin','')
  # Reject missing, null, and cross-origin browser requests (CSRF protection).
  parsed=urlsplit(origin)
  if parsed.scheme not in ('http','https') or parsed.netloc.lower()!=request.host.lower():return error('Недопустимый источник запроса.',403)
  if request.path not in ('/api/login','/api/register','/api/recovery-request','/api/email/verify','/api/password/reset-request','/api/password/reset'):
   s=session()
   if not s:return error('Необходим вход.',401)
   if not hmac.compare_digest(s['csrf'],request.headers.get('X-CSRF-Token','')):return error('Ошибка проверки сессии.',403)
@app.after_request
def headers(resp):
 resp.headers['X-Content-Type-Options']='nosniff';resp.headers['Referrer-Policy']='same-origin';resp.headers['Cache-Control']='no-store'
 resp.headers['Content-Security-Policy']="default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'" + (" 'nonce-"+g.script_nonce+"'" if getattr(g,'script_nonce',None) else "") + "; connect-src 'self' blob:; img-src 'self' data: blob:; base-uri 'none'; form-action 'self'"
 return resp
def session():
 if hasattr(g,'s'):return g.s
 token=request.cookies.get('rift_session','')
 if os.environ.get('RIFT_PREVIEW_TOKEN')=='1':
  preview=request.headers.get('X-Preview-Session','')
  if preview: token=preview
 if not token:g.s=None;return None
 digest=hashlib.sha256(token.encode()).hexdigest()
 g.s=db().execute('SELECT sessions.*,users.login,users.display_name,users.is_admin FROM sessions JOIN users ON users.id=sessions.user_id WHERE token_hash=? AND expires>?',(digest,int(time.time()))).fetchone()
 return g.s
def limit(key):
 now=time.time(); entries=[t for t in LIMIT.get(key,[]) if now-t<600];entries.append(now);LIMIT[key]=entries
 return len(entries)>12
def new_session(user_id):
 token=secrets.token_urlsafe(32); csrf=secrets.token_urlsafe(32)
 db().execute('INSERT INTO sessions VALUES (?,?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),user_id,csrf,int(time.time())+7*86400));db().commit()
 resp=jsonify(ok=True,csrf=csrf,**({'preview_token':token} if os.environ.get('RIFT_PREVIEW_TOKEN')=='1' else {}));resp.set_cookie('rift_session',token,max_age=7*86400,httponly=True,secure=os.environ.get('RIFT_SECURE_COOKIE','1')=='1',samesite='None' if os.environ.get('RIFT_SECURE_COOKIE','1')=='1' else 'Lax',partitioned=os.environ.get('RIFT_SECURE_COOKIE','1')=='1',path='/');return resp
@app.get('/')
def page():
 # Start loading scripts from the document head; defer keeps execution after parsing.
 with open(os.path.join(ROOT,'web.html'),encoding='utf-8') as f:html=f.read()
 with open(os.path.join(ROOT,'app.js'),'rb') as f:version=hashlib.sha256(f.read()).hexdigest()[:16]
 html=html.replace('<script src="/app.js" defer></script><script src="/assets/lane3d.js" defer></script>','')
 scripts='<script src="/app.js?v='+version+'" defer></script><script src="/assets/lane3d.js" defer></script>'
 html=html.replace('</head>',scripts+'</head>',1)
 # Compress HTML only when the browser advertises gzip support.
 if request.accept_encodings['gzip'] > 0:
  resp=make_response(gzip.compress(html.encode('utf-8'),compresslevel=6))
  resp.headers['Content-Encoding']='gzip';resp.headers['Vary']='Accept-Encoding'
  resp.headers['Content-Type']='text/html; charset=utf-8'
  return resp
 return make_response(html)

@app.get('/assets/<name>')
def role_asset(name):
 if name not in {'role-top.svg','role-jungle.svg','role-middle.svg','role-bottom.svg','role-utility.svg','step-profile.jpg','step-calendar.jpg','step-game.jpg','lane3d.js','ha_orderminionmelee.glb','ha_chaosminionmelee.glb','ha_orderminionranged.glb','ha_chaosminionranged.glb','ha_orderminionsiege.glb','ha_chaosminionsiege.glb','lane-background.jpg'}:return error('Файл не найден.',404)
 return send_from_directory(os.path.join(ROOT,'assets'),name)
@app.get('/app.js')
def js():return send_from_directory(ROOT,'app.js')
@app.get('/api/session')
def get_session():
 s=session()
 if not s:return jsonify(authenticated=False)
 return jsonify(authenticated=True,csrf=s['csrf'],login=s['login'],display_name=s['display_name'],is_admin=bool(s['is_admin']))
@app.post('/api/register')
def register():
 if limit('reg:'+request.remote_addr):return error('Слишком много попыток. Попробуйте позже.',429)
 data=request.get_json(silent=True) or {};login=data.get('login','');password=data.get('password','')
 if not isinstance(login,str) or not (3<=len(login)<=32) or not all(c.isascii() and (c.isalnum() or c in '_.-') for c in login):return error('Логин: 3–32 латинские буквы, цифры и знаки _ . -')
 if not isinstance(password,str) or not (12<=len(password)<=256):return error('Пароль должен содержать от 12 до 256 символов.')
 encoded=hash_password(password)
 try:
  cur=db().execute('INSERT INTO users(login,passhash,display_name) VALUES(?,?,?)',(login,encoded,login));db().commit()
 except sqlite3.IntegrityError:return error('Не удалось зарегистрировать этот логин.',409)
 return jsonify(ok=True)
@app.post('/api/login')
def login():
 d=request.get_json(silent=True) or {};name=d.get('login','');pw=d.get('password','')
 if not isinstance(name,str) or not isinstance(pw,str) or len(name)>32 or len(pw)>256:return error('Неверный логин или пароль.',401)
 if limit('ip:'+request.remote_addr) or limit('user:'+name.lower()):return error('Слишком много попыток. Попробуйте позже.',429)
 u=db().execute('SELECT * FROM users WHERE login=?',(name,)).fetchone()
 if not u or not verify_password(u['passhash'],pw):return error('Неверный логин или пароль.',401)
 if password_needs_rehash(u['passhash']):db().execute('UPDATE users SET passhash=? WHERE id=?',(hash_password(pw),u['id']));db().commit()
 return new_session(u['id'])
@app.post('/api/logout')
def logout():
 s=session();db().execute('DELETE FROM sessions WHERE token_hash=?',(s['token_hash'],));db().commit();r=jsonify(ok=True);r.delete_cookie('rift_session',path='/');return r
@app.get('/api/profile')
def profile_get():
 s=session()
 if not s:return error('Необходим вход.',401)
 u=db().execute('SELECT * FROM users WHERE id=?',(s['user_id'],)).fetchone()
 try:discord=decrypt_discord(u['discord_enc']) if u['discord_enc'] else ''
 except Exception:app.logger.error('Cannot decrypt Discord value');return error('Не удалось прочитать данные профиля.',500)
 try: email=decrypt_discord(u['email_enc']) if u['email_enc'] else ''
 except Exception:app.logger.error('Cannot decrypt email');return error('Не удалось прочитать данные профиля.',500)
 return jsonify(display_name=u['display_name'],discord=discord,rank=u['rank'],lp=u['lp'],main_role=u['main_role'],alt_roles=[x for x in (u['alt1'],u['alt2']) if x],email=email,has_avatar=bool(u['avatar_blob']))
@app.put('/api/profile')
def profile_put():
 d=request.get_json(silent=True) or {};name=d.get('display_name','');discord=d.get('discord','');rank=d.get('rank','');lp=d.get('lp',0);main=d.get('main_role','');alts=d.get('alt_roles',[])
 if not isinstance(name,str) or not 1<=len(name.strip())<=40:return error('Ник должен содержать от 1 до 40 символов.')
 if not isinstance(discord,str) or len(discord)>100:return error('Discord: не более 100 символов.')
 if rank not in RANKS or main not in ROLES or not isinstance(alts,list) or len(alts)!=2 or any(x not in ROLES for x in alts) or len(set([main]+alts))!=3:return error('Выбери ранг, основную роль и две разные запасные роли.')
 if type(lp)!=int or not 0<=lp<=100000:return error('Некорректное количество LP.')
 if rank not in ('Мастер','Грандмастер','Претендент'):lp=0
 uid=session()['user_id'];db().execute('BEGIN IMMEDIATE')
 previous=db().execute('SELECT rank,lp,main_role,alt1,alt2 FROM users WHERE id=?',(uid,)).fetchone()
 changed=tuple(previous)!=(rank,lp,main,alts[0],alts[1])
 db().execute('UPDATE users SET display_name=?,discord_enc=?,rank=?,lp=?,main_role=?,alt1=?,alt2=? WHERE id=?',(name.strip(),encrypt_discord(discord) if discord else None,rank,lp,main,alts[0],alts[1],uid))
 if changed:invalidate_results_for_player(uid,'Игрок изменил ранг или роли; состав будет подобран заново.')
 db().commit();return jsonify(ok=True)

def audit_admin(action,target):
 db().execute('INSERT INTO admin_audit(actor_id,action,target,created) VALUES(?,?,?,?)',(session()['user_id'],action,str(target),int(time.time())))
def invalidate_results_for_player(uid,reason):
 slots=[r['slot'] for r in db().execute('SELECT t.slot FROM team_results t JOIN bookings b ON b.slot=t.slot JOIN games g ON g.id=t.slot WHERE b.user_id=? AND g.starts>?',(uid,time.time()))]
 for slot in slots:
  db().execute('DELETE FROM team_results WHERE slot=?',(slot,))
  db().execute('INSERT OR IGNORE INTO balance_jobs(slot) VALUES(?)',(slot,))
  notify_admins('Состав требует повторного подбора',reason,slot)

def notify_ids(ids,title,body,slot=None):
 now=int(time.time())
 db().executemany('INSERT INTO notifications(user_id,slot,title,body,created) VALUES(?,?,?,?,?)',[(int(uid),slot,title,body,now) for uid in set(ids)])
def notify_admins(title,body,slot=None):
 notify_ids([r['id'] for r in db().execute('SELECT id FROM users WHERE is_admin=1')],title,body,slot)
def notify_players(slot,title,body):
 notify_ids([r['user_id'] for r in db().execute('SELECT user_id FROM bookings WHERE slot=?',(slot,))],title,body,slot)
def notify_result(slot,result):
 status=result['status']
 if status=='balanced':
  notify_players(slot,'Команды сформированы','Откройте кастомку, чтобы посмотреть состав и список запасных.')
  notify_admins('Состав готов к проверке','Автоподбор предложил команды.',slot)
 elif status=='over_threshold':notify_admins('Нужен выбор состава','Не удалось достичь разницы 15%; выберите один из двух вариантов.',slot)
 elif status=='roles_infeasible':notify_admins('Команды не собраны','Из записавшихся нельзя составить две команды с учётом допустимых ролей.',slot)

MSK=ZoneInfo('Europe/Moscow')
def slot_data(timestamp):
 try:
  local=datetime.fromtimestamp(int(timestamp), MSK)
 except (ValueError,TypeError,OverflowError,OSError): return None
 if local.minute or local.second or local.microsecond or local.hour not in list(range(9,24))+list(range(0,4)):return None
 day=local.date()-timedelta(days=1) if local.hour<4 else local.date()
 today=datetime.now(MSK).date()
 if day<today or day>today+timedelta(days=6):return None
 return local
def event_start(event_id):
 row=db().execute('SELECT starts FROM games WHERE id=?',(event_id,)).fetchone()
 if row:return row['starts']
 if event_id<10000000000 and slot_data(event_id):return event_id
 return None
def event_data(event_id):
 game=db().execute('SELECT starts FROM games WHERE id=?',(event_id,)).fetchone()
 if not game:return slot_data(event_id) if event_id<10000000000 else None
 try:
  local=datetime.fromtimestamp(game['starts'],MSK);today=datetime.now(MSK).date()
  if not today-timedelta(days=1)<=local.date()<=today+timedelta(days=8):return None
  return local
 except (ValueError,OverflowError,OSError):return None

@app.get('/api/calendar')
def calendar_api():
 if not session():return error('Необходим вход.',401)
 today=datetime.now(MSK).date();now=int(time.time());days=[];all_starts=[]
 for index in range(7):
  day=today+timedelta(days=index);slots=[]
  for hour in list(range(9,24))+list(range(0,4)):
   actual=day+timedelta(days=1) if hour<4 else day
   start=int(datetime.combine(actual,clock_time(hour),MSK).timestamp());all_starts.append(start)
   slots.append({'start':start,'hour':f'{hour:02d}:00','actual_date':actual.isoformat(),'past':start<=now,'events':[]})
  days.append({'date':day.isoformat(),'slots':slots})
 startmin=min(min(all_starts),now);startmax=max(all_starts)+3600
 counts={r['slot']:{'count':r['n'],'joined':bool(r['mine'])} for r in db().execute('SELECT slot,COUNT(*) AS n,MAX(CASE WHEN user_id=? THEN 1 ELSE 0 END) AS mine FROM bookings GROUP BY slot',(session()['user_id'],))}
 games=db().execute('SELECT id,starts,original_start FROM games WHERE starts>=? AND starts<=? ORDER BY starts,id',(startmin,startmax)).fetchall()
 lookup={slot['start']:slot for d in days for slot in d['slots']};extra=[]
 for row in games:
  event={'id':row['id'],'start':row['starts'],'moved':row['original_start'] is not None,**counts.get(row['id'],{'count':0,'joined':False})}
  if row['starts'] in lookup:lookup[row['starts']]['events'].append(event)
  elif event['count']:extra.append(event)
 for d in days:
  for slot in d['slots']:
   if not any(x['id']==slot['start'] for x in slot['events']):slot['events'].insert(0,{'id':slot['start'],'start':slot['start'],'count':0,'joined':False,'moved':False})
   slot['events'].sort(key=lambda x:(x['id']!=slot['start'],x['id']))
 return jsonify(days=days,extra=extra,now=now)
@app.get('/api/slot/<int:stamp>')
def view_slot(stamp):
 s=session()
 if not s:return error('Необходим вход.',401)
 local=event_data(stamp)
 if local is None:return error('Слот недоступен.',404)
 rows=db().execute('SELECT users.display_name, users.main_role, users.alt1, users.alt2, users.rank, users.lp, users.weight_override, CASE WHEN users.avatar_blob IS NULL THEN 0 ELSE 1 END AS has_avatar, bookings.id AS booking_id, bookings.user_id FROM bookings JOIN users ON users.id=bookings.user_id WHERE bookings.slot=? ORDER BY bookings.created, bookings.id',(stamp,)).fetchall()
 saved=db().execute('SELECT result,selected FROM team_results WHERE slot=?',(stamp,)).fetchone()
 result=json.loads(saved['result']) if saved else None
 selected=saved['selected'] if saved else None
 if result and result.get('status')=='over_threshold' and not s['is_admin']:
  if not selected: result={'status':'awaiting_admin'}
  else: result={'status':'balanced','recommended':result[selected]}; selected='recommended'
 # Points are administrative information; remove them from the response itself.
 if result and not s['is_admin']:
  for key in ('recommended','role_priority','balance_priority'):
   if key in result:
    result[key].pop('weights',None)
    for team in result[key].get('teams',[]):
     for player in team:player.pop('weight',None)
 from balancer import Player,base_weight
 participants=[]
 for r in rows:
  d={'id':str(r['user_id']),'name':r['display_name'],'role':r['main_role'] or 'Не указана','has_avatar':bool(r['has_avatar'])}
  if s['is_admin']:
   p=Player(str(r['user_id']),r['rank'],r['lp'],r['main_role'],(r['alt1'],r['alt2']),r['booking_id'],r['weight_override'])
   d.update({'allowed':[r['alt1'],r['alt2']],'base_weight':float(base_weight(p))})
  participants.append(d)
 game=db().execute('SELECT original_start FROM games WHERE id=?',(stamp,)).fetchone()
 return jsonify(id=stamp,start=int(local.timestamp()),original_start=game['original_start'] if game else None,participants=participants,joined=any(r['user_id']==s['user_id'] for r in rows),past=local.timestamp()<=time.time(),result=result,selected=selected,is_admin=bool(s['is_admin']))
@app.post('/api/slot/<int:stamp>/join')
def join_slot(stamp):
 local=event_data(stamp)
 if not local or local.timestamp()<=time.time():return error('Запись на этот час недоступна.',400)
 u=db().execute('SELECT main_role,alt1,alt2 FROM users WHERE id=?',(session()['user_id'],)).fetchone()
 if not u or not all(u):return error('Сначала заполните и сохраните роли в профиле.',400)
 try:
  db().execute('BEGIN IMMEDIATE')
  local=event_data(stamp)
  if not local or local.timestamp()<=time.time():db().rollback();return error('Запись на этот час недоступна.',400)
  starts=int(local.timestamp())
  db().execute('INSERT OR IGNORE INTO games(id,starts) VALUES(?,?)',(stamp,starts))
  game=db().execute('SELECT * FROM games WHERE id=?',(stamp,)).fetchone()
  db().execute('INSERT INTO bookings(slot,user_id,created) VALUES(?,?,?)',(stamp,session()['user_id'],time.time_ns()))
  saved=db().execute('SELECT result FROM team_results WHERE slot=?',(stamp,)).fetchone()
  count=db().execute('SELECT COUNT(*) FROM bookings WHERE slot=?',(stamp,)).fetchone()[0]
  actual_id=stamp;moved=False
  if count==10 and not game['ever_formed'] and not saved and time.time()>starts-3600:
   while True:
    actual_id=1000000000000+secrets.randbelow(8000000000000)
    if not db().execute('SELECT 1 FROM games WHERE id=?',(actual_id,)).fetchone():break
   db().execute('INSERT INTO games(id,starts,original_start) VALUES(?,?,?)',(actual_id,starts+3600,starts))
   db().execute('UPDATE bookings SET slot=? WHERE slot=?',(actual_id,stamp))
   db().execute('DELETE FROM balance_jobs WHERE slot=?',(stamp,))
   moved=True
   notify_admins('Кастомка перенесена','Десятый игрок записался менее чем за час до начала. Игра перенесена на следующий час.',actual_id)
   notify_players(actual_id,'Кастомка перенесена','Десятый участник записался менее чем за час. Игра перенесена на следующий час.')
  elif saved:
   result=json.loads(saved['result']);uid=str(session()['user_id'])
   for key in ('recommended','role_priority','balance_priority'):
    if key in result and uid not in result[key]['reserve']:result[key]['reserve'].append(uid)
   db().execute('UPDATE team_results SET result=? WHERE slot=?',(json.dumps(result,ensure_ascii=False),stamp))
   notify_admins('Новый участник после подбора','Игрок записался и добавлен в запас; текущий состав сохранён.',stamp)
  db().commit()
 except sqlite3.IntegrityError:db().rollback();return error('Вы уже записаны на этот час.',409)
 return jsonify(ok=True,event_id=actual_id,moved=moved)
@app.post('/api/slot/<int:stamp>/leave')
def leave_slot(stamp):
 if not event_data(stamp) or event_start(stamp)<=time.time():return error('Отменить запись на этот час нельзя.',400)
 db().execute('BEGIN IMMEDIATE')
 had_result=db().execute('SELECT 1 FROM team_results WHERE slot=?',(stamp,)).fetchone() is not None
 deleted=db().execute('DELETE FROM bookings WHERE slot=? AND user_id=?',(stamp,session()['user_id']))
 if not deleted.rowcount:
  db().rollback();return error('Вы не записаны на эту игру.',404)
 if had_result:
  db().execute('INSERT OR IGNORE INTO balance_jobs(slot) VALUES(?)',(stamp,))
  notify_admins('Участник отменил запись','Прежний состав сброшен. Подбор повторится, когда останется не менее 10 участников.',stamp)
 db().execute('DELETE FROM team_results WHERE slot=?',(stamp,));db().commit();return jsonify(ok=True)

def roster_for_slot(stamp):
 return [dict(row) for row in db().execute("SELECT users.id,users.display_name,users.rank,users.lp,users.main_role,users.alt1,users.alt2,users.weight_override,bookings.id AS booking_id,bookings.created FROM bookings JOIN users ON users.id=bookings.user_id WHERE bookings.slot=? ORDER BY bookings.created,bookings.id",(stamp,)).fetchall()]
@app.post('/api/slot/<int:stamp>/balance')
def balance_slot(stamp):
 if not session()['is_admin']:return error('Только администратор может запускать подбор.',403)
 if not event_data(stamp) or event_start(stamp)<=time.time():return error('Подбор для этого часа недоступен.',400)
 roster=roster_for_slot(stamp)
 if len(roster)<10:return error('Для подбора нужно не менее 10 записавшихся.',400)
 from balancer import Player,select_teams
 try:
  players=[Player(str(r['id']),r['rank'],r['lp'],r['main_role'],(r['alt1'],r['alt2']),r['booking_id'],r['weight_override']) for r in roster]
  result=select_teams(players)
 except (ValueError,RuntimeError) as exc:
  app.logger.warning('Balance failed: %s',type(exc).__name__)
  return error('Не удалось выполнить подбор. Проверьте данные участников.',400)
 # Optimize outside the lock, then atomically reject a result computed on old data.
 db().execute('BEGIN IMMEDIATE')
 if roster_for_slot(stamp)!=roster:
  db().rollback();return error('Список участников изменился во время подбора. Запустите его ещё раз.',409)
 selected='recommended' if result['status']=='balanced' else None
 db().execute('INSERT OR REPLACE INTO team_results(slot,result,selected,created) VALUES(?,?,?,?)',(stamp,json.dumps(result,ensure_ascii=False),selected,int(time.time())))
 db().execute('UPDATE games SET ever_formed=1 WHERE id=?',(stamp,))
 db().execute('DELETE FROM balance_jobs WHERE slot=?',(stamp,));notify_result(stamp,result);audit_admin('balance',stamp);db().commit();return jsonify(ok=True,status=result['status'])
@app.post('/api/slot/<int:stamp>/choose')
def choose_slot(stamp):
 if not session()['is_admin']:return error('Только администратор может выбрать состав.',403)
 if not event_data(stamp) or event_start(stamp)<=time.time():return error('Кастомка недоступна.',400)
 choice=(request.get_json(silent=True) or {}).get('choice')
 if choice not in ('role_priority','balance_priority'):return error('Неизвестный вариант.',400)
 db().execute('BEGIN IMMEDIATE')
 saved=db().execute('SELECT result FROM team_results WHERE slot=?',(stamp,)).fetchone()
 if not saved or json.loads(saved['result']).get('status')!='over_threshold':
  db().rollback();return error('Варианты устарели. Запустите подбор заново.',409)
 db().execute('UPDATE team_results SET selected=? WHERE slot=?',(choice,stamp));notify_players(stamp,'Команды сформированы','Администратор выбрал состав. Откройте кастомку, чтобы его посмотреть.');audit_admin('choose_composition',stamp);db().commit();return jsonify(ok=True)

@app.post('/api/slot/<int:stamp>/move-back')
def move_back(stamp):
 if not session()['is_admin']:return error('Только администратор может перемещать игру.',403)
 db().execute('BEGIN IMMEDIATE')
 game=db().execute('SELECT * FROM games WHERE id=?',(stamp,)).fetchone()
 if not game or game['original_start'] is None or game['original_start']<=time.time():
  db().rollback();return error('Вернуть эту игру на прежний час нельзя.',400)
 db().execute('UPDATE games SET starts=?,original_start=NULL WHERE id=?',(game['original_start'],stamp))
 if not db().execute('SELECT 1 FROM team_results WHERE slot=?',(stamp,)).fetchone():db().execute('INSERT OR IGNORE INTO balance_jobs(slot) VALUES(?)',(stamp,))
 notify_players(stamp,'Время кастомки изменено','Администратор вернул игру на первоначальный час.')
 notify_admins('Время кастомки изменено','Игра возвращена на первоначальное время.',stamp)
 audit_admin('move_back',stamp);db().commit();return jsonify(ok=True)

@app.post('/api/slot/<int:stamp>/manual')
def manual_slot(stamp):
 if not session()['is_admin']:return error('Только администратор может изменять состав.',403)
 if not event_data(stamp) or event_start(stamp)<=time.time():return error('Кастомка недоступна.',400)
 data=request.get_json(silent=True) or {};teams=data.get('teams')
 if not isinstance(teams,list) or len(teams)!=2 or any(not isinstance(t,list) or len(t)!=5 for t in teams):return error('Укажите пять игроков в каждой команде.',400)
 flat=[str(x) for team in teams for x in team]
 if len(set(flat))!=10:return error('Один игрок не может занимать несколько мест.',400)
 from balancer import Player,base_weight,ROLES
 from fractions import Fraction
 db().execute('BEGIN IMMEDIATE');roster=roster_for_slot(stamp);players={str(r['id']):r for r in roster}
 if any(x not in players for x in flat):db().rollback();return error('Список участников изменился. Обновите страницу.',409)
 resultteams=[];sums=[]
 try:
  for team in teams:
   out=[];total=Fraction(0)
   for i,pid in enumerate(team):
    r=players[str(pid)];player=Player(str(r['id']),r['rank'],r['lp'],r['main_role'],(r['alt1'],r['alt2']),r['booking_id'],r['weight_override'])
    basic=base_weight(player);role=ROLES[i];w=basic if role==player.main else basic*Fraction(2,3);total+=w
    out.append({'id':str(pid),'role':role,'is_primary':role==player.main,'is_forbidden':role not in (player.main,*player.allowed),'weight':float(w)})
   resultteams.append(out);sums.append(total)
 except ValueError:
  db().rollback();return error('Некорректные данные участника.',400)
 result={'teams':resultteams,'weights':[float(x) for x in sums],'difference_percent':float(abs(sums[0]-sums[1])/max(sums)*100),'primary_count':sum(p['is_primary'] for t in resultteams for p in t),'reserve':[r['id'] for r in roster if str(r['id']) not in flat]}
 result['reserve']=[str(i) for i in result['reserve']]
 saved={'status':'balanced','recommended':result,'manual':True}
 db().execute('INSERT OR REPLACE INTO team_results(slot,result,selected,created) VALUES(?,?,?,?)',(stamp,json.dumps(saved,ensure_ascii=False),'recommended',int(time.time())));db().execute('UPDATE games SET ever_formed=1 WHERE id=?',(stamp,));db().execute('DELETE FROM balance_jobs WHERE slot=?',(stamp,));notify_players(stamp,'Состав команды изменён','Администратор изменил состав кастомки.');audit_admin('manual_composition',stamp);db().commit();return jsonify(ok=True)
@app.get('/api/admin/users')
def admin_users():
 s=session()
 if not s:return error('Необходим вход.',401)
 if not s['is_admin']:return error('Доступ запрещён.',403)
 return jsonify(users=[dict(r) for r in db().execute('SELECT id,login,display_name,rank,lp,weight_override,is_admin FROM users ORDER BY id')])
@app.post('/api/admin/users/<int:uid>/weight')
def admin_weight(uid):
 if not session()['is_admin']:return error('Доступ запрещён.',403)
 data=request.get_json(silent=True) or {};value=data.get('weight')
 if value is not None:
  from decimal import Decimal,InvalidOperation
  try:
   if isinstance(value,bool):raise ValueError()
   num=Decimal(str(value))
   if not num.is_finite() or num<=0 or num>1000 or num.as_tuple().exponent < -2:raise ValueError()
   value=str(num)
  except (InvalidOperation,ValueError):return error('Вес — число от 0 до 1000, не более двух знаков после запятой.',400)
 db().execute('BEGIN IMMEDIATE')
 previous=db().execute('SELECT weight_override FROM users WHERE id=?',(uid,)).fetchone()
 if not previous:db().rollback();return error('Пользователь не найден.',404)
 if previous['weight_override']!=value:
  db().execute('UPDATE users SET weight_override=? WHERE id=?',(value,uid))
  invalidate_results_for_player(uid,'Администратор изменил вес участника; состав будет подобран заново.')
  audit_admin('weight_changed',uid)
 db().commit();return jsonify(ok=True)

@app.get('/api/admin/audit')
def admin_audit():
 if not session():return error('Необходим вход.',401)
 if not session()['is_admin']:return error('Доступ запрещён.',403)
 rows=db().execute('SELECT a.id,a.action,a.target,a.created,u.login AS actor FROM admin_audit a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 50').fetchall()
 return jsonify(items=[dict(r) for r in rows])

@app.post('/api/admin/users/<int:uid>/role')
def admin_role(uid):
 if not session()['is_admin']:return error('Доступ запрещён.',403)
 role=(request.get_json(silent=True) or {}).get('is_admin')
 if type(role) is not bool:return error('Укажите роль пользователя.',400)
 db().execute('BEGIN IMMEDIATE')
 target=db().execute('SELECT is_admin FROM users WHERE id=?',(uid,)).fetchone()
 if not target:db().rollback();return error('Пользователь не найден.',404)
 if uid==session()['user_id'] and not role:
  db().rollback();return error('Нельзя снять права администратора у самого себя.',400)
 if target['is_admin'] and not role and db().execute('SELECT COUNT(*) FROM users WHERE is_admin=1').fetchone()[0]<=1:
  db().rollback();return error('В системе должен оставаться хотя бы один администратор.',400)
 if bool(target['is_admin'])!=role:
  db().execute('UPDATE users SET is_admin=? WHERE id=?',(int(role),uid))
  audit_admin('grant_admin' if role else 'revoke_admin',uid)
  notify_ids([uid],'Права доступа изменены','Ваши права доступа были изменены администратором.')
 db().commit();return jsonify(ok=True)

def scheduled_balance(stamp):
 from balancer import Player,select_teams
 roster=roster_for_slot(stamp)
 if len(roster)<10:return
 players=[Player(str(r['id']),r['rank'],r['lp'],r['main_role'],(r['alt1'],r['alt2']),r['booking_id'],r['weight_override']) for r in roster]
 result=select_teams(players)
 db().execute('BEGIN IMMEDIATE')
 if roster_for_slot(stamp)!=roster or db().execute('SELECT 1 FROM team_results WHERE slot=?',(stamp,)).fetchone():db().rollback();return
 selected='recommended' if result['status']=='balanced' else None
 db().execute('INSERT INTO team_results(slot,result,selected,created) VALUES(?,?,?,?)',(stamp,json.dumps(result,ensure_ascii=False),selected,int(time.time())))
 db().execute('UPDATE games SET ever_formed=1 WHERE id=?',(stamp,))
 db().execute('DELETE FROM balance_jobs WHERE slot=?',(stamp,));notify_result(stamp,result);db().commit()
def scheduler_loop():
 # Development server only. Production requires a separate reliable singleton worker.
 while True:
  try:
   with app.app_context():
    now=int(time.time())
    candidates=db().execute("SELECT b.slot FROM bookings b JOIN games g ON g.id=b.slot LEFT JOIN team_results r ON b.slot=r.slot LEFT JOIN balance_jobs j ON b.slot=j.slot WHERE g.starts>? AND r.slot IS NULL AND (g.starts<=? OR j.slot IS NOT NULL) GROUP BY b.slot HAVING COUNT(*)>=10 AND (MAX(CASE WHEN j.slot IS NOT NULL THEN 1 ELSE 0 END)=1 OR SUM(CASE WHEN b.created<=(g.starts-3600)*1000000000 THEN 1 ELSE 0 END)>=10) ORDER BY g.starts LIMIT 10",(now,now+3600)).fetchall()
    for c in candidates:
     try:scheduled_balance(c['slot'])
     except Exception:
      db().rollback();app.logger.exception('Background balancing failed for slot %s',c['slot'])
  except Exception:app.logger.exception('Background balancing iteration failed')
  time.sleep(20)

@app.get('/api/notifications')
def list_notifications():
 s=session()
 if not s:return error('Необходим вход.',401)
 rows=db().execute('SELECT id,slot,title,body,created,read FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 100',(s['user_id'],)).fetchall()
 unread=db().execute('SELECT COUNT(*) FROM notifications WHERE user_id=? AND read=0',(s['user_id'],)).fetchone()[0]
 return jsonify(items=[dict(r) for r in rows],unread=unread)
@app.post('/api/notifications/read-all')
def mark_all_notifications():
 db().execute('UPDATE notifications SET read=1 WHERE user_id=?',(session()['user_id'],));db().commit();return jsonify(ok=True)
@app.post('/api/notifications/<int:nid>/read')
def mark_notification(nid):
 cursor=db().execute('UPDATE notifications SET read=1 WHERE user_id=? AND id=?',(session()['user_id'],nid));db().commit()
 if cursor.rowcount!=1:return error('Уведомление не найдено.',404)
 return jsonify(ok=True)

@app.post('/api/recovery-request')
def recovery_request():
 if limit('recovery:'+request.remote_addr):return error('Слишком много обращений. Попробуйте позже.',429)
 data=request.get_json(silent=True) or {};login=data.get('login');contact=data.get('contact');body=data.get('body')
 if not all(isinstance(v,str) for v in (login,contact,body)) or not (3<=len(login.strip())<=32 and 1<=len(contact.strip())<=100 and 5<=len(body.strip())<=2000):return error('Заполните логин, Discord и описание обращения.',400)
 db().execute('INSERT INTO submissions(kind,claim_enc,contact_enc,body_enc,created) VALUES(?,?,?,?,?)',('recovery',encrypt_discord(login.strip()),encrypt_discord(contact.strip()),encrypt_discord(body.strip()),int(time.time())))
 notify_admins('Обращение о восстановлении доступа','Проверьте раздел обращений администратора.');db().commit();return jsonify(ok=True)
@app.post('/api/suggestions')
def send_suggestion():
 if session()['is_admin']:return error('Форма предложений доступна участникам.',403)
 if limit('suggest:'+str(session()['user_id'])):return error('Слишком много обращений. Попробуйте позже.',429)
 body=(request.get_json(silent=True) or {}).get('body')
 if not isinstance(body,str) or not 5<=len(body.strip())<=2000:return error('Предложение должно содержать от 5 до 2000 символов.',400)
 db().execute('INSERT INTO submissions(kind,user_id,body_enc,created) VALUES(?,?,?,?)',('suggestion',session()['user_id'],encrypt_discord(body.strip()),int(time.time())))
 notify_admins('Новое предложение','Проверьте предложения участников.');db().commit();return jsonify(ok=True)
@app.get('/api/admin/submissions')
def admin_submissions():
 s=session()
 if not s:return error('Необходим вход.',401)
 if not s['is_admin']:return error('Доступ запрещён.',403)
 rows=db().execute('SELECT s.*,u.display_name FROM submissions s LEFT JOIN users u ON s.user_id=u.id ORDER BY s.id DESC LIMIT 100').fetchall();out=[]
 try:
  for r in rows:out.append({'id':r['id'],'kind':r['kind'],'name':r['display_name'],'login':decrypt_discord(r['claim_enc']) if r['claim_enc'] else '', 'contact':decrypt_discord(r['contact_enc']) if r['contact_enc'] else '', 'body':decrypt_discord(r['body_enc']),'created':r['created'],'read':bool(r['read'])})
 except Exception:app.logger.exception('Cannot decrypt submission');return error('Не удалось прочитать обращения.',500)
 return jsonify(items=out)
@app.post('/api/admin/submissions/<int:uid>/read')
def read_submission(uid):
 if not session()['is_admin']:return error('Доступ запрещён.',403)
 result=db().execute('UPDATE submissions SET read=1 WHERE id=?',(uid,));db().commit()
 if not result.rowcount:return error('Обращение не найдено.',404)
 return jsonify(ok=True)

def mail_ready():
 base=os.environ.get('RIFT_PUBLIC_BASE_URL','').rstrip('/')
 parsed=urlsplit(base)
 return bool(os.environ.get('RIFT_SMTP_HOST') and os.environ.get('RIFT_SMTP_FROM') and parsed.scheme=='https' and parsed.netloc and not parsed.query and not parsed.fragment and not parsed.path)
def send_mail(address,subject,body):
 msg=EmailMessage();msg['From']=os.environ['RIFT_SMTP_FROM'];msg['To']=address;msg['Subject']=subject;msg.set_content(body)
 host=os.environ['RIFT_SMTP_HOST'];port=int(os.environ.get('RIFT_SMTP_PORT','465'));user=os.environ.get('RIFT_SMTP_USER');password=os.environ.get('RIFT_SMTP_PASSWORD')
 context=ssl.create_default_context()
 if port==465:client=smtplib.SMTP_SSL(host,port,timeout=15,context=context)
 else:
  client=smtplib.SMTP(host,port,timeout=15);client.ehlo();client.starttls(context=context);client.ehlo()
 with client:
  if user:
   if not password:raise RuntimeError('SMTP password is missing')
   client.login(user,password)
  client.send_message(msg)
def valid_email(value):
 if not isinstance(value,str) or len(value)>254 or len(value)<3 or '\r' in value or '\n' in value:return False
 display,address=parseaddr(value)
 return not display and address==value and address.count('@')==1 and all(address.split('@')) and ' ' not in address

def issue_token(user_id,kind,address):
 token=secrets.token_urlsafe(32);digest=hashlib.sha256(token.encode()).hexdigest();expires=int(time.time())+3600
 db().execute('DELETE FROM email_tokens WHERE user_id=? AND kind=?',(user_id,kind))
 db().execute('INSERT INTO email_tokens(token_hash,user_id,kind,email_enc,expires) VALUES(?,?,?,?,?)',(digest,user_id,kind,encrypt_discord(address),expires));db().commit()
 link=os.environ['RIFT_PUBLIC_BASE_URL'].rstrip('/')+'/#'+('verify' if kind=='verify' else 'reset')+'='+token
 try:send_mail(address,'Rift Lobby — '+('подтверждение почты' if kind=='verify' else 'восстановление пароля'),'Откройте ссылку в течение часа:\n'+link+'\n\nЕсли вы не запрашивали это действие, проигнорируйте письмо.')
 except Exception:
  db().execute('DELETE FROM email_tokens WHERE token_hash=?',(digest,));db().commit();app.logger.warning('Email delivery failed');return False
 return True
@app.post('/api/email/request-verification')
def request_email():
 if limit('email:'+str(session()['user_id'])):return error('Слишком много попыток. Попробуйте позже.',429)
 address=(request.get_json(silent=True) or {}).get('email')
 if not valid_email(address):return error('Введите корректный адрес почты.',400)
 if not mail_ready():return error('Отправка почты пока не настроена. Адрес не сохранён.',503)
 if not issue_token(session()['user_id'],'verify',address):return error('Не удалось отправить письмо. Попробуйте позже.',503)
 return jsonify(ok=True)
@app.post('/api/email/verify')
def verify_email():
 token=(request.get_json(silent=True) or {}).get('token')
 if not isinstance(token,str) or len(token)>128:return error('Ссылка недействительна или устарела.',400)
 digest=hashlib.sha256(token.encode()).hexdigest();db().execute('BEGIN IMMEDIATE')
 r=db().execute("SELECT * FROM email_tokens WHERE token_hash=? AND kind='verify' AND expires>?",(digest,int(time.time()))).fetchone()
 if not r:db().rollback();return error('Ссылка недействительна или устарела.',400)
 db().execute('UPDATE users SET email_enc=? WHERE id=?',(r['email_enc'],r['user_id']));db().execute('DELETE FROM email_tokens WHERE user_id=? AND kind=?',(r['user_id'],'verify'));db().commit();return jsonify(ok=True)
@app.post('/api/email/remove')
def remove_email():
 if limit('email-remove:'+str(session()['user_id'])):return error('Слишком много попыток. Попробуйте позже.',429)
 current=(request.get_json(silent=True) or {}).get('password')
 if not isinstance(current,str) or len(current)>256:return error('Введите текущий пароль.',400)
 uid=session()['user_id'];u=db().execute('SELECT passhash FROM users WHERE id=?',(uid,)).fetchone()
 if not verify_password(u['passhash'],current):return error('Текущий пароль неверен.',403)
 db().execute('UPDATE users SET email_enc=NULL WHERE id=?',(uid,));db().execute('DELETE FROM email_tokens WHERE user_id=?',(uid,));db().commit();return jsonify(ok=True)

@app.post('/api/password/change')
def change_password():
 if limit('pwd:'+str(session()['user_id'])):return error('Слишком много попыток. Попробуйте позже.',429)
 d=request.get_json(silent=True) or {};old=d.get('current');new=d.get('new')
 if not isinstance(old,str) or len(old)>256 or not isinstance(new,str) or not 12<=len(new)<=256:return error('Новый пароль должен содержать от 12 до 256 символов.',400)
 u=db().execute('SELECT passhash FROM users WHERE id=?',(session()['user_id'],)).fetchone()
 if not verify_password(u['passhash'],old):return error('Текущий пароль неверен.',403)
 encoded=hash_password(new);uid=session()['user_id']
 db().execute('UPDATE users SET passhash=? WHERE id=?',(encoded,uid));db().execute('DELETE FROM sessions WHERE user_id=?',(uid,));db().execute('DELETE FROM email_tokens WHERE user_id=? AND kind=?',(uid,'reset'));db().commit()
 resp=jsonify(ok=True);resp.delete_cookie('rift_session',path='/');return resp
@app.post('/api/password/reset-request')
def reset_request():
 if limit('reset:'+request.remote_addr):return error('Слишком много попыток. Попробуйте позже.',429)
 d=request.get_json(silent=True) or {};login=d.get('login');address=d.get('email')
 if not isinstance(login,str) or len(login)>32 or not valid_email(address):return error('Введите логин и корректный адрес почты.',400)
 if not mail_ready():return error('Восстановление по почте пока не настроено.',503)
 u=db().execute('SELECT id,email_enc FROM users WHERE login=?',(login,)).fetchone()
 if u and u['email_enc']:
  try:
   if hmac.compare_digest(decrypt_discord(u['email_enc']).casefold().encode('utf-8'),address.casefold().encode('utf-8')):issue_token(u['id'],'reset',address)
  except Exception:app.logger.warning('Could not process reset request')
 return jsonify(ok=True)
@app.post('/api/password/reset')
def reset_password():
 if limit('reset-token:'+request.remote_addr):return error('Слишком много попыток. Попробуйте позже.',429)
 d=request.get_json(silent=True) or {};token=d.get('token');password=d.get('password')
 if not isinstance(token,str) or len(token)>128 or not isinstance(password,str) or not 12<=len(password)<=256:return error('Некорректная ссылка или пароль.',400)
 digest=hashlib.sha256(token.encode()).hexdigest();encoded=hash_password(password);db().execute('BEGIN IMMEDIATE')
 r=db().execute("SELECT user_id FROM email_tokens WHERE token_hash=? AND kind='reset' AND expires>?",(digest,int(time.time()))).fetchone()
 if not r:db().rollback();return error('Ссылка недействительна или устарела.',400)
 uid=r['user_id'];db().execute('UPDATE users SET passhash=? WHERE id=?',(encoded,uid));db().execute('DELETE FROM sessions WHERE user_id=?',(uid,));db().execute('DELETE FROM email_tokens WHERE user_id=? AND kind=?',(uid,'reset'));db().commit();return jsonify(ok=True)
@app.get('/api/avatar/user/<int:uid>')
def get_user_avatar(uid):
 if not session():return error('Необходим вход.',401)
 u=db().execute('SELECT avatar_blob FROM users WHERE id=?',(uid,)).fetchone()
 if not u or not u['avatar_blob']:return error('Аватар не установлен.',404)
 from flask import Response
 return Response(u['avatar_blob'],mimetype='image/png')
@app.get('/api/avatar/me')
def get_avatar():
 if not session():return error('Необходим вход.',401)
 u=db().execute('SELECT avatar_blob FROM users WHERE id=?',(session()['user_id'],)).fetchone()
 if not u['avatar_blob']:return error('Аватар не установлен.',404)
 from flask import Response
 return Response(u['avatar_blob'],mimetype='image/png')
@app.post('/api/avatar')
def set_avatar():
 if limit('avatar:'+str(session()['user_id'])):return error('Слишком много загрузок. Попробуйте позже.',429)
 uploaded=request.files.get('avatar')
 if not uploaded:return error('Выберите изображение.',400)
 raw=uploaded.stream.read(1024*1024+1)
 if len(raw)>1024*1024:return error('Изображение должно быть не более 1 МБ.',400)
 try:
  with warnings.catch_warnings():
   warnings.simplefilter('error',Image.DecompressionBombWarning)
   image=Image.open(io.BytesIO(raw))
   if image.format not in ('PNG','JPEG','WEBP') or image.width*image.height>20_000_000:raise ValueError('format or size')
   image.seek(0);image=ImageOps.exif_transpose(image);image=ImageOps.fit(image.convert('RGB'),(256,256),method=Image.Resampling.LANCZOS)
   out=io.BytesIO();image.save(out,format='PNG',optimize=True);image.close()
 except (UnidentifiedImageError,OSError,ValueError,Image.DecompressionBombError,Image.DecompressionBombWarning):return error('Нужно изображение PNG, JPEG или WebP до 1 МБ.',400)
 db().execute('UPDATE users SET avatar_blob=? WHERE id=?',(out.getvalue(),session()['user_id']));db().commit();return jsonify(ok=True)
@app.post('/api/avatar/remove')
def remove_avatar():
 db().execute('UPDATE users SET avatar_blob=NULL WHERE id=?',(session()['user_id'],));db().commit();return jsonify(ok=True)

@app.errorhandler(413)
def large(e):return error('Запрос слишком большой.',413)
app.config['MAX_CONTENT_LENGTH']=2*1024*1024
if __name__=='__main__':
 if not os.environ.get('RIFT_DISCORD_ENCRYPTION_KEY'):raise RuntimeError('Set RIFT_DISCORD_ENCRYPTION_KEY first')
 init();threading.Thread(target=scheduler_loop,daemon=True,name='test-scheduler').start();app.run(host='0.0.0.0',port=int(os.environ.get('PORT','5000')),debug=False)
