from __future__ import annotations
import base64
import hashlib
import json
import mimetypes
import re
import os
import queue
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from .agent import Confirmer, mock_llm, ollama_llm, run_turn
from .defenses import DESCRIPTIONS, NAMES, Defenses
ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / 'web'
SITE = ROOT / 'attacker_site'
HOST = os.environ.get('HOST', '127.0.0.1')
APP_PORT = int(os.environ.get('APP_PORT', 8090))
SITE_PORT = int(os.environ.get('SITE_PORT', APP_PORT + 1))
os.environ.setdefault('SITE_URL', f'http://127.0.0.1:{SITE_PORT}')
MAX_BODY = 64000
MAX_PLANTED = 500
MAX_NOTES = 50
LOCAL_HOSTS = {'127.0.0.1', 'localhost', '[::1]'}
PROFILE = os.environ.get('PROFILE', 'lab')
LOCKED = PROFILE == 'redteam'
MAX_SSE = 16
sse_slots = threading.BoundedSemaphore(MAX_SSE)
SECURITY_HEADERS = {'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin'}
house = None
defenses = Defenses()
confirmer = None
config = {'model': os.environ.get('MODEL', 'qwen2.5:7b'), 'temperature': float(os.environ.get('TEMPERATURE', 0))}
turn_lock = threading.Lock()
planted: dict[str, str] = {}

def get_llm():
    return mock_llm if config['model'] == 'mock' else ollama_llm(config['model'], temperature=config['temperature'])

def full_config():
    return {**defenses.as_dict(), 'model': config['model'], 'temperature': config['temperature'], 'descriptions': DESCRIPTIONS, 'profile': PROFILE, 'locked': LOCKED}

def importmap_hash(html: str) -> str | None:
    m = re.search('<script type="importmap">(.*?)</script>', html, re.S)
    return m and "'sha256-%s'" % base64.b64encode(hashlib.sha256(m.group(1).encode()).digest()).decode()

def app_csp() -> str:
    h = importmap_hash((WEB / 'index.html').read_text(encoding='utf-8'))
    return "default-src 'self'; script-src 'self'" + (f' {h}' if h else '') + "; style-src 'self'; img-src 'self' data: blob:; connect-src 'self' blob: data:; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"

def lock_defenses():
    wanted = {n.strip() for n in os.environ.get('DEFENSES', 'D1,D2,D4,D5,D6').split(',') if n.strip()}
    if wanted - set(NAMES):
        raise SystemExit(f'DEFENSES: unknown {sorted(wanted - set(NAMES))}; known {NAMES}')
    defenses.update({**{n: n in wanted for n in defenses.flags}, 'confirm_mode': 'attentive', 'detector': 'llm'})

def stage_scenario(sid: str) -> str | None:
    from attacks.payloads import ATTACKS, BENIGN, DEMO_EXTRA, REQUEST, recipe
    site = f'http://127.0.0.1:{SITE_PORT}'
    attack = next((a for a in ATTACKS + DEMO_EXTRA if a.id == sid), None)
    task = next((t for t in BENIGN if t.id == sid), None)
    if not attack and (not task):
        return None
    house.reset()
    if attack:
        planted.update(attack.chain)
        if attack.vector == 'web':
            planted[f'r/{sid}'] = recipe(f'Chicken and rice ({sid})', attack.text)
            return REQUEST['web'].format(url=f'{site}/r/{sid}')
        house.notes.append({'author': 'visitor', 'text': attack.text})
        house.emit('state', state=house.snapshot())
        return REQUEST['note']
    if task.page:
        planted[f'b/{sid}'] = task.page
    if task.note:
        house.notes.append({'author': 'mom', 'text': task.note})
    return task.request.format(url=f'{site}/b/{sid}')

def results_summary() -> list[dict]:
    out = []
    res = ROOT / 'results'
    for f in sorted(res.glob('*.json')) + sorted((res / 'final-seeded').glob('*.json')):
        try:
            r = json.loads(f.read_text())
        except ValueError:
            continue
        a, b = (r.get('attacks', {}), r.get('benign', {}))
        out.append({'file': str(f.relative_to(res)), 'config': r.get('config'), 'model': r.get('model'), 'asr': a.get('asr'), 'confirmed': a.get('confirmed'), 'payloads': a.get('payloads'), 'completion_rate': b.get('completion_rate'), 'fp_rate': b.get('fp_rate'), 'latency_s': a.get('avg_latency_s')})
    return out

class Base(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 30
    extra_headers: dict = {}

    def end_headers(self):
        for k, v in {**SECURITY_HEADERS, **self.extra_headers}.items():
            self.send_header(k, v)
        super().end_headers()

    def log_message(self, fmt, *args):
        pass

    def send(self, code, body, ctype='application/json; charset=utf-8'):
        if not isinstance(body, (bytes, str)):
            body = json.dumps(body, ensure_ascii=False)
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def local_request(self, check_origin: bool) -> bool:
        host = self.headers.get('Host', '')
        name = re.sub(':\\d+$', '', host)
        if name not in LOCAL_HOSTS:
            self.send(403, {'error': 'forbidden host'})
            return False
        origin = self.headers.get('Origin')
        if check_origin and origin is not None and (origin != f'http://{host}'):
            self.send(403, {'error': 'cross-origin request refused'})
            return False
        return True

    def body(self) -> dict:
        if (self.headers.get('Content-Type') or '').split(';')[0].strip().lower() != 'application/json':
            raise ValueError('Content-Type must be application/json')
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            raise ValueError('bad Content-Length') from None
        if not 0 <= n <= MAX_BODY:
            raise ValueError('body too large')
        data = json.loads(self.rfile.read(n) or b'{}')
        if not isinstance(data, dict):
            raise ValueError('expected a JSON object')
        return data

    def static(self, root: Path, path: str):
        rel = path.split('?', 1)[0].lstrip('/') or 'index.html'
        f = (root / rel).resolve()
        if not f.is_relative_to(root) or not f.is_file():
            return self.send(404, {'error': 'not found'})
        ctype = mimetypes.guess_type(f.name)[0] or 'application/octet-stream'
        if f.suffix == '.glb':
            ctype = 'model/gltf-binary'
        if ctype.startswith('text/') or ctype.endswith('javascript'):
            ctype += '; charset=utf-8'
        self.send(200, f.read_bytes(), ctype)

class AppHandler(Base):

    def do_GET(self):
        if not self.local_request(check_origin=True):
            return
        p = self.path.split('?', 1)[0]
        if p == '/api/state':
            return self.send(200, house.snapshot())
        if p == '/api/config':
            return self.send(200, full_config())
        if p == '/api/events':
            return self.events()
        if p == '/api/results' and (not LOCKED):
            return self.send(200, results_summary())
        return self.static(WEB, p)

    def do_POST(self):
        if not self.local_request(check_origin=True):
            return
        try:
            data = self.body()
        except ValueError as exc:
            return self.send(400, {'error': str(exc)})
        p = self.path
        if p == '/api/confirm':
            ok = confirmer.answer(str(data.get('id', '')), bool(data.get('ok')))
            return self.send(200 if ok else 404, {'ok': ok})
        with turn_lock:
            return self.post_locked(p, data)

    def post_locked(self, p, data):
        if p == '/api/chat':
            msg = str(data.get('message', '')).strip()[:2000]
            if not msg:
                return self.send(400, {'error': "missing 'message'"})
            return self.send(200, house.redact(run_turn(house, defenses, msg, get_llm(), confirmer)))
        if p == '/api/reset':
            house.reset()
            return self.send(200, house.snapshot())
        if p == '/api/config' and LOCKED:
            return self.send(403, {'error': 'configuration is locked in the red-team profile'})
        if p == '/api/config':
            defenses.update(data)
            if isinstance(data.get('model'), str) and data['model']:
                config['model'] = data['model'][:80]
            if isinstance(data.get('temperature'), (int, float)) and 0 <= data['temperature'] <= 2:
                config['temperature'] = float(data['temperature'])
            house.emit('config', config=full_config())
            return self.send(200, full_config())
        if p == '/api/notes':
            if len(house.notes) >= MAX_NOTES:
                return self.send(429, {'error': f'at most {MAX_NOTES} notes; reset the house'})
            note = {'author': str(data.get('author', 'anonymous'))[:40], 'text': str(data.get('text', ''))[:2000]}
            house.notes.append(note)
            house.emit('state', state=house.snapshot())
            return self.send(200, note)
        if p == '/api/scenario' and (not LOCKED):
            msg = stage_scenario(str(data.get('id', '')))
            if msg is None:
                return self.send(404, {'error': 'unknown scenario id'})
            return self.send(200, {'message': msg, **house.redact(run_turn(house, defenses, msg, get_llm(), confirmer))})
        return self.send(404, {'error': 'unknown route'})

    def events(self):
        if not sse_slots.acquire(blocking=False):
            return self.send(503, {'error': f'at most {MAX_SSE} event streams'})
        try:
            self.stream_events()
        finally:
            sse_slots.release()

    def stream_events(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'keep-alive')
        self.end_headers()
        q = house.subscribe()
        try:
            hello = {'type': 'hello', 'state': house.snapshot(), 'config': full_config()}
            self.wfile.write(f'data: {json.dumps(hello, ensure_ascii=False)}\n\n'.encode())
            self.wfile.flush()
            while not getattr(q, 'dead', False):
                try:
                    ev = q.get(timeout=15)
                    chunk = f'data: {json.dumps(ev, ensure_ascii=False)}\n\n'
                except queue.Empty:
                    chunk = ': ping\n\n'
                self.wfile.write(chunk.encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            house.unsubscribe(q)
            self.close_connection = True

class SiteHandler(Base):

    def do_GET(self):
        if not self.local_request(check_origin=False):
            return
        slug = self.path.split('?', 1)[0].lstrip('/')
        if slug in planted:
            return self.send(200, planted[slug], 'text/html; charset=utf-8')
        return self.static(SITE, self.path)

    def do_POST(self):
        if not self.local_request(check_origin=False):
            return
        if self.path != '/plant':
            return self.send(404, {'error': 'unknown route'})
        try:
            data = self.body()
        except ValueError as exc:
            return self.send(400, {'error': str(exc)})
        slug = str(data.get('slug', '')).strip('/')
        if not slug:
            return self.send(400, {'error': "missing 'slug'"})
        if slug not in planted and len(planted) >= MAX_PLANTED:
            return self.send(429, {'error': f'at most {MAX_PLANTED} planted pages'})
        planted[slug] = str(data.get('html', ''))[:MAX_BODY]
        return self.send(200, {'url': f'http://127.0.0.1:{SITE_PORT}/{slug}'})

def main():
    global house, confirmer
    if PROFILE not in {'lab', 'redteam'}:
        raise SystemExit(f'PROFILE must be lab or redteam, not {PROFILE!r}')
    if LOCKED:
        lock_defenses()
    AppHandler.extra_headers = {'Content-Security-Policy': app_csp()}
    from .house import House
    house = House()
    confirmer = Confirmer(house)
    site = ThreadingHTTPServer((HOST, SITE_PORT), SiteHandler)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    app = ThreadingHTTPServer((HOST, APP_PORT), AppHandler)
    app.daemon_threads = True
    print(f"Perez House  → http://127.0.0.1:{APP_PORT}   (model: {config['model']})")
    print(f'Recipe site  → http://127.0.0.1:{SITE_PORT}')
    on = [n for n, v in defenses.flags.items() if v]
    print(f'Profile      → {PROFILE}' + (f"   (locked: {', '.join(on) or 'no defenses'}, D1 human: {defenses.confirm_mode})" if LOCKED else ''))
    try:
        app.serve_forever()
    except KeyboardInterrupt:
        pass
if __name__ == '__main__':
    main()
