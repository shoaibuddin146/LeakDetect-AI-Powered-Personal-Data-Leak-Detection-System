"""One-time SQLite plaintext migration. Back up database AND encryption key first.
Usage: python migrate_encryption.py instance/data_leak_detector.db
"""
import os, sqlite3, sys, shutil
from dotenv import load_dotenv
load_dotenv()
from datetime import datetime
from field_crypto import PREFIX, cipher

FIELDS = {'monitored_data':['data_value'], 'detections':['matched_value','snippet'], 'scraped_content':['content']}

def migrate(path):
    c = cipher()
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    backup = path + '.backup-' + datetime.now().strftime('%Y%m%d%H%M%S')
    shutil.copy2(path, backup)
    print('BACKUP CREATED:', backup)
    con = sqlite3.connect(path)
    try:
        con.execute('BEGIN IMMEDIATE')
        for table, columns in FIELDS.items():
            for col in columns:
                for rowid, value in con.execute(f'SELECT rowid, {col} FROM {table} WHERE {col} IS NOT NULL').fetchall():
                    if value.startswith(PREFIX):
                        c.decrypt(value[len(PREFIX):].encode())
                        continue
                    encrypted = PREFIX + c.encrypt(value.encode()).decode()
                    con.execute(f'UPDATE {table} SET {col}=? WHERE rowid=?', (encrypted, rowid))
        con.commit()
        print('Migration completed. Verify database before deleting backup; backup contains plaintext.')
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: python migrate_encryption.py instance/data_leak_detector.db')
    migrate(sys.argv[1])
