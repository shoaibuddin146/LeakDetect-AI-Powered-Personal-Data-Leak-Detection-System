"""
Console process log: every step of the real-time pipeline is printed here.
ASCII-only output so it never crashes on Windows consoles.
Set CONSOLE_VERBOSE=false in .env to hide the detailed 'info' lines.
"""
import os
import sys
from datetime import datetime

if os.name == 'nt':
    os.system('')          # switches on ANSI colours in Windows 10/11 terminals
try:
    sys.stdout.reconfigure(errors='replace')   # never crash on odd characters
except Exception:
    pass

VERBOSE = os.environ.get('CONSOLE_VERBOSE', 'true').lower() == 'true'
USE_COLOR = sys.stdout.isatty() and not os.environ.get('NO_COLOR')

TAG_COLORS = {'CONFIG': '36', 'SCHED': '36', 'SCAN': '35;1', 'SOURCE': '34', 'WEB': '34',
              'AI': '32', 'STORE': '33', 'ALERT': '31', 'APP': '37'}
LEVEL_COLORS = {'ok': '32;1', 'warn': '33;1', 'error': '31;1'}


def _c(code, text):
    return f'\033[{code}m{text}\033[0m' if USE_COLOR else text


def log(tag, msg, level='info'):
    if level == 'info' and not VERBOSE:
        return
    ts = datetime.now().strftime('%H:%M:%S')
    color = LEVEL_COLORS.get(level) or TAG_COLORS.get(tag, '37')
    stage = {'CONFIG': 'Configuration', 'SCHED': 'Scheduler', 'SCAN': 'Scan', 'SOURCE': 'Data source', 'WEB': 'Web search', 'AI': 'AI analysis', 'ML': 'Machine learning', 'LOCAL': 'Local analysis', 'PRIVACY': 'Privacy check', 'CLOUD': 'Cloud analysis', 'OPTIONS': 'Scan settings', 'STORE': 'Database', 'DETECTION': 'Detection', 'ALERT': 'Notification', 'APP': 'Application'}.get(tag, tag)
    print(f'{ts} | {stage:<18} | {level.upper():<7} | {msg}', flush=True)


def banner(text):
    line = '=' * 64
    print(_c('36;1', f'{line}\n  {text}\n{line}'), flush=True)


def mask_key(key):
    if not key:
        return '(none)'
    return key[:7] + '...' + key[-4:] if len(key) > 12 else '***'
