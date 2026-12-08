"""Local-only launcher: creates an isolated database and listens on loopback."""
import os
import sys
import threading
import webbrowser
from pathlib import Path
from cryptography.fernet import Fernet

root = Path(__file__).resolve().parent
os.chdir(root)
key_path = root / 'local-key.txt'
database = root / 'local-test.sqlite3'
if not key_path.exists():
    if database.exists():
        raise SystemExit('Encryption key local-key.txt is missing. Restore it from a backup; do not replace it while the database exists.')
    key_path.write_text(Fernet.generate_key().decode('ascii'), encoding='ascii')
os.environ['RIFT_DISCORD_ENCRYPTION_KEY'] = key_path.read_text(encoding='ascii').strip()
os.environ['RIFT_DB'] = str(database)
os.environ['RIFT_SECURE_COOKIE'] = '0'
os.environ.pop('RIFT_PREVIEW_TOKEN', None)

import app
from security import hash_password

first_run = not database.exists()
app.init()
if first_run:
    with app.app.app_context():
        db = app.db()
        for name, admin, main, alt1, alt2 in [
            ('Admin', 1, 'Топ', 'Лес', 'Мид'),
            ('Test', 0, 'Мид', 'АДК', 'Поддержка'),
        ]:
            db.execute('INSERT INTO users(login,passhash,display_name,is_admin,main_role,alt1,alt2) VALUES(?,?,?,?,?,?,?)',
                       (name, hash_password('123'), name, admin, main, alt1, alt2))
        db.commit()

port = int(os.environ.get('RIFT_LOCAL_PORT', '5000'))
url = f'http://127.0.0.1:{port}/'
print('\nRift Lobby local test:', url, flush=True)
print('Initial local accounts: Admin / 123, Test / 123 (only on the first launch).', flush=True)
print('Keep this window open. Press Ctrl+C to stop.', flush=True)
threading.Thread(target=app.scheduler_loop, daemon=True, name='local-scheduler').start()
if os.environ.get('RIFT_NO_BROWSER') != '1':
    threading.Timer(1.5, lambda: webbrowser.open(url)).start()
app.app.run(host='127.0.0.1', port=port, debug=False, use_reloader=False)
