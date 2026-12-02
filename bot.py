import asyncio, aiohttp, sqlite3, os, re, json, time, socket, random, tempfile
from urllib.parse import quote, unquote, urlparse
from datetime import datetime

TOKEN = os.environ.get("BOT_TOKEN", "")
ADMIN_ID = 5976578763
API = f"https://api.telegram.org/bot{TOKEN}"
FILE_API = f"https://api.telegram.org/file/bot{TOKEN}"
DB_FILE = "osint_bot.db"
LOCAL_DB_DIR = "db"

try:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
    PIL_OK = True
except Exception:
    PIL_OK = False

try:
    import pytesseract
    OCR_OK = True
except Exception:
    OCR_OK = False

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    try:
        pdfmetrics.registerFont(TTFont('DejaVu', '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'))
        PDF_FONT = 'DejaVu'
    except Exception:
        PDF_FONT = 'Helvetica'
    PDF_OK = True
except Exception:
    PDF_OK = False

class GaiResolver(aiohttp.abc.AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
        return [{"hostname": host, "host": i[4][0], "port": port, "family": i[0], "proto": i[2], "flags": socket.AI_NUMERICHOST} for i in infos]
    async def close(self): pass

socket.setdefaulttimeout(15)

RE_IP = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
RE_DOMAIN = re.compile(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
RE_PHONE = re.compile(r'^\+?\d{10,15}$')
RE_EMAIL = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')

SHERLOCK_SITES = {
    "GitHub": "https://github.com/{}", "VK": "https://vk.com/{}", "Instagram": "https://www.instagram.com/{}/",
    "TikTok": "https://www.tiktok.com/@{}", "Telegram": "https://t.me/{}", "Twitter": "https://twitter.com/{}",
    "Reddit": "https://www.reddit.com/user/{}", "Steam": "https://steamcommunity.com/id/{}",
    "Twitch": "https://www.twitch.tv/{}", "Pinterest": "https://www.pinterest.com/{}/",
    "Pastebin": "https://pastebin.com/u/{}", "Flickr": "https://www.flickr.com/people/{}",
    "SoundCloud": "https://soundcloud.com/{}", "YouTube": "https://www.youtube.com/@{}",
    "DockerHub": "https://hub.docker.com/u/{}", "Medium": "https://medium.com/@{}",
    "Behance": "https://www.behance.net/{}", "Dribbble": "https://dribbble.com/{}",
    "DeviantArt": "https://www.deviantart.com/{}", "AboutMe": "https://about.me/{}",
    "GitLab": "https://gitlab.com/{}", "Keybase": "https://keybase.io/{}",
    "HackerNews": "https://news.ycombinator.com/user?id={}", "Mastodon": "https://mastodon.social/@{}",
    "Vimeo": "https://vimeo.com/{}", "Wattpad": "https://www.wattpad.com/user/{}",
    "BitBucket": "https://bitbucket.org/{}/", "CodePen": "https://codepen.io/{}",
    "Gumroad": "https://gumroad.com/{}", "Ko-fi": "https://ko-fi.com/{}",
    "Patreon": "https://www.patreon.com/{}", "ProductHunt": "https://www.producthunt.com/@{}",
    "SlideShare": "https://www.slideshare.net/{}", "Trello": "https://trello.com/{}",
    "AskFM": "https://ask.fm/{}", "Badoo": "https://badoo.com/en/{}",
    "Goodreads": "https://www.goodreads.com/{}",
}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Mobile/15E148 Safari/604.1",
]

BLOCK_DOMAINS = set("""google.com google.ru googleusercontent.com gstatic.com bing.com yandex.ru yandex.com yastatic.net
duckduckgo.com yahoo.com yimg.com baidu.com so.com sogou.com facebook.com fb.com twitter.com x.com t.co
youtube.com youtu.be wikipedia.org amazon.com microsoft.com live.com msn.com adobe.com apple.com cloudflare.com
doubleclick.net googlesyndication.com w3.org schema.org""".split())

BLOCK_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".webmanifest", ".json")

user_states = {}
last_msg_time = {}
spam_warnings = {}

def get_headers(extra=None):
    h = {"User-Agent": random.choice(USER_AGENTS), "Accept-Language": "ru,en;q=0.9",
         "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
    if extra: h.update(extra)
    return h

def main_keyboard():
    return {"keyboard": [
        [{"text": "👤 Поиск по нику"}, {"text": "📱 Поиск по номеру"}],
        [{"text": "🔍 Поиск в сети"}, {"text": "🌐 IP Инфо"}],
        [{"text": "🕵️ Анализ текста"}, {"text": "📧 Утечки"}, {"text": "🌍 WHOIS"}],
        [{"text": "💳 Карта (полный)"}, {"text": "📝 Документы"}, {"text": "📦 JSON Экспорт"}],
        [{"text": "🔗 Трансформация"}, {"text": "🛡 Shodan IP"}, {"text": "📄 PDF Отчет"}],
        [{"text": "📡 TG Кэш"}, {"text": "🕸 SpiderFoot/OTX"}, {"text": "ℹ️ Помощь"}]
    ], "resize_keyboard": True, "is_persistent": True}

def doc_keyboard():
    return {"keyboard": [
        [{"text": "Поиск по ИНН"}, {"text": "Поиск по СНИЛС"}],
        [{"text": "Поиск по паспорту"}, {"text": "Судебные дела"}],
        [{"text": "⬅️ Назад в меню"}]
    ], "resize_keyboard": True, "is_persistent": True}

def init_db():
    conn = sqlite3.connect(DB_FILE); c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS cache (query TEXT PRIMARY KEY, result TEXT, timestamp REAL)')
    c.execute('CREATE TABLE IF NOT EXISTS users (user_id INTEGER PRIMARY KEY, username TEXT, joined REAL, last_seen REAL, is_banned INTEGER DEFAULT 0)')
    c.execute('CREATE TABLE IF NOT EXISTS monitors (user_id INTEGER, keyword TEXT)')
    c.execute('''CREATE TABLE IF NOT EXISTS tg_cache (
        channel TEXT, post_id INTEGER, date TEXT, text TEXT, url TEXT,
        PRIMARY KEY(channel, post_id)
    )''')
    c.execute('CREATE INDEX IF NOT EXISTS idx_tg_text ON tg_cache(text)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_tg_channel ON tg_cache(channel)')
    c.execute('''CREATE TABLE IF NOT EXISTS local_db (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT, value TEXT, raw TEXT
    )''')
    c.execute('CREATE INDEX IF NOT EXISTS idx_local_value ON local_db(value)')
    c.execute('''CREATE TABLE IF NOT EXISTS leaks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT, phone TEXT, username TEXT, password TEXT,
        source TEXT, extra TEXT, added REAL
    )''')
    c.execute('CREATE INDEX IF NOT EXISTS idx_leaks_email ON leaks(email)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_leaks_phone ON leaks(phone)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_leaks_user ON leaks(username)')
    c.execute('''CREATE TABLE IF NOT EXISTS usernames_seen (
        username TEXT, platform TEXT, url TEXT, found REAL,
        PRIMARY KEY(username, platform)
    )''')
    c.execute('CREATE INDEX IF NOT EXISTS idx_us_user ON usernames_seen(username)')
    c.execute('''CREATE TABLE IF NOT EXISTS entities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entity_a TEXT, entity_b TEXT, relation TEXT, source TEXT,
        confidence REAL, added REAL,
        UNIQUE(entity_a, entity_b, relation)
    )''')
    c.execute('CREATE INDEX IF NOT EXISTS idx_ent_a ON entities(entity_a)')
    c.execute('CREATE INDEX IF NOT EXISTS idx_ent_b ON entities(entity_b)')
    c.execute('''CREATE TABLE IF NOT EXISTS domains (
        domain TEXT PRIMARY KEY, whois TEXT, dns TEXT, updated REAL
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS ips (
        ip TEXT PRIMARY KEY, geo TEXT, updated REAL
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS phones (
        phone TEXT PRIMARY KEY, info TEXT, updated REAL
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS emails (
        email TEXT PRIMARY KEY, info TEXT, updated REAL
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS import_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT, rows INTEGER, ts REAL
    )''')
    conn.commit(); conn.close()

def load_local_db():
    import glob
    conn = sqlite3.connect(DB_FILE); c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM local_db")
    if c.fetchone()[0] > 0:
        conn.close(); return
    total = 0
    for path in glob.glob(os.path.join(LOCAL_DB_DIR, "*.txt")):
        source = os.path.basename(path).replace(".txt", "")
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                batch = []
                for line in f:
                    line = line.strip()
                    if not line: continue
                    val = line.split(":")[0].split("|")[0].strip().lower()
                    if not val: continue
                    batch.append((source, val, line[:500]))
                    if len(batch) >= 5000:
                        c.executemany("INSERT INTO local_db (source, value, raw) VALUES (?, ?, ?)", batch)
                        total += len(batch); batch = []
                if batch:
                    c.executemany("INSERT INTO local_db (source, value, raw) VALUES (?, ?, ?)", batch)
                    total += len(batch)
        except Exception as e:
            print(f"[local_db] {path}: {e}")
    conn.commit(); conn.close()
    print(f"[local_db] загружено {total} записей")

def search_local(query, limit=10):
    q = query.strip().lower()
    if not q or len(q) < 3: return []
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("SELECT source, raw FROM local_db WHERE value LIKE ? LIMIT ?", (f"%{q}%", limit))
        rows = c.fetchall(); conn.close()
        return rows
    except: return []

def get_db_stats():
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        out = ["🗄 Локальная БД:"]
        for table in ["local_db", "leaks", "usernames_seen", "entities", "tg_cache", "domains", "ips", "phones", "emails", "cache", "monitors", "users"]:
            try:
                c.execute(f"SELECT COUNT(*) FROM {table}")
                out.append(f"  {table}: {c.fetchone()[0]}")
            except: out.append(f"  {table}: -")
        conn.close()
        return "\n".join(out)
    except Exception as e: return f"Ошибка: {e}"

def db_search_all(query):
    q = query.strip().lower()
    if not q: return "Пустой запрос."
    conn = sqlite3.connect(DB_FILE); c = conn.cursor()
    out = [f"🗄 Поиск по БД: '{query}'"]
    try:
        c.execute("SELECT source, raw FROM local_db WHERE value LIKE ? LIMIT 15", (f"%{q}%",))
        rows = c.fetchall()
        if rows:
            out.append(f"\n📂 local_db ({len(rows)}):")
            for src, raw in rows: out.append(f"  [{src}] {raw[:200]}")
    except: pass
    try:
        c.execute("SELECT email, phone, username, password, source FROM leaks WHERE email LIKE ? OR phone LIKE ? OR username LIKE ? LIMIT 15",
                  (f"%{q}%", f"%{q}%", f"%{q}%"))
        rows = c.fetchall()
        if rows:
            out.append(f"\n📂 leaks ({len(rows)}):")
            for em, ph, us, pw, src in rows:
                out.append(f"  {em or '-'} | {ph or '-'} | {us or '-'} | {pw or '-'} | {src or '-'}")
    except: pass
    try:
        c.execute("SELECT platform, url FROM usernames_seen WHERE username = ? LIMIT 10", (q,))
        rows = c.fetchall()
        if rows:
            out.append(f"\n👤 usernames_seen ({len(rows)}):")
            for plat, url in rows: out.append(f"  {plat}: {url}")
    except: pass
    try:
        c.execute("SELECT entity_b, relation, source FROM entities WHERE entity_a LIKE ? LIMIT 10", (f"%{q}%",))
        rows = c.fetchall()
        if rows:
            out.append(f"\n🔗 Связи от '{query}':")
            for b, rel, src in rows: out.append(f"  → {b} ({rel}) [{src}]")
    except: pass
    try:
        c.execute("SELECT channel, url, text FROM tg_cache WHERE text LIKE ? LIMIT 10", (f"%{q}%",))
        rows = c.fetchall()
        if rows:
            out.append(f"\n📡 TG посты ({len(rows)}):")
            for ch, url, txt in rows: out.append(f"  @{ch}: {txt[:100]}\n  {url}")
    except: pass
    try:
        c.execute("SELECT whois FROM domains WHERE domain = ?", (q,))
        row = c.fetchone()
        if row: out.append(f"\n🌍 WHOIS:\n  {row[0][:500]}")
    except: pass
    try:
        c.execute("SELECT geo FROM ips WHERE ip = ?", (q,))
        row = c.fetchone()
        if row: out.append(f"\n🌐 IP:\n  {row[0][:500]}")
    except: pass
    try:
        c.execute("SELECT info FROM phones WHERE phone = ?", (q,))
        row = c.fetchone()
        if row: out.append(f"\n📱 Телефон:\n  {row[0][:500]}")
    except: pass
    try:
        c.execute("SELECT info FROM emails WHERE email = ?", (q,))
        row = c.fetchone()
        if row: out.append(f"\n📧 Email:\n  {row[0][:500]}")
    except: pass
    conn.close()
    return "\n".join(out) if len(out) > 1 else "В локальной БД ничего не найдено."

def db_save_domain(domain, whois_text, dns_text):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO domains (domain, whois, dns, updated) VALUES (?, ?, ?, ?)",
                  (domain, whois_text, dns_text, time.time()))
        conn.commit(); conn.close()
    except: pass

def db_save_ip(ip, geo):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO ips (ip, geo, updated) VALUES (?, ?, ?)", (ip, geo, time.time()))
        conn.commit(); conn.close()
    except: pass

def db_save_phone(phone, info):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO phones (phone, info, updated) VALUES (?, ?, ?)", (phone, info, time.time()))
        conn.commit(); conn.close()
    except: pass

def db_save_email(email, info):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO emails (email, info, updated) VALUES (?, ?, ?)", (email, info, time.time()))
        conn.commit(); conn.close()
    except: pass

def db_save_username(username, platform, url):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO usernames_seen (username, platform, url, found) VALUES (?, ?, ?, ?)",
                  (username, platform, url, time.time()))
        conn.commit(); conn.close()
    except: pass

def db_save_entity(a, b, relation, source, confidence=1.0):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO entities (entity_a, entity_b, relation, source, confidence, added) VALUES (?, ?, ?, ?, ?, ?)",
                  (a, b, relation, source, confidence, time.time()))
        conn.commit(); conn.close()
    except: pass

def db_import_leaks_file(path):
    if not os.path.exists(path): return 0
    conn = sqlite3.connect(DB_FILE); c = conn.cursor()
    n = 0; now = time.time()
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            email = phone = user = pw = ""
            if ":" in line: left, pw = line.split(":", 1)
            else: left = line
            if "@" in left: email = left
            elif RE_PHONE.match(left): phone = left
            else: user = left
            try:
                c.execute("INSERT INTO leaks (email, phone, username, password, source, extra, added) VALUES (?, ?, ?, ?, ?, ?, ?)",
                          (email, phone, user, pw, "import", "", now))
                n += 1
            except: pass
    c.execute("INSERT INTO import_log (filename, rows, ts) VALUES (?, ?, ?)", (path, n, now))
    conn.commit(); conn.close()
    return n

def db_import_usernames_file(path):
    if not os.path.exists(path): return 0
    conn = sqlite3.connect(DB_FILE); c = conn.cursor()
    n = 0; now = time.time()
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip().lstrip("@")
            if not line: continue
            u = line.split()[0]
            try:
                c.execute("INSERT OR REPLACE INTO usernames_seen (username, platform, url, found) VALUES (?, ?, ?, ?)",
                          (u.lower(), "telegram", f"https://t.me/{u}", now))
                n += 1
            except: pass
    c.execute("INSERT INTO import_log (filename, rows, ts) VALUES (?, ?, ?)", (path, n, now))
    conn.commit(); conn.close()
    return n

def db_export_table(table):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute(f"SELECT * FROM {table}")
        cols = [d[0] for d in c.description]
        rows = c.fetchall(); conn.close()
        data = [dict(zip(cols, r)) for r in rows]
        return json.dumps(data, ensure_ascii=False, indent=2, default=str)
    except Exception as e: return f"Ошибка: {e}"

def update_last_seen(user_id, username):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        now = time.time()
        c.execute("INSERT INTO users (user_id, username, joined, last_seen) VALUES (?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET username=?, last_seen=?", (user_id, username, now, now, username, now))
        conn.commit(); conn.close()
    except: pass

def is_banned(user_id):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("SELECT is_banned FROM users WHERE user_id=?", (user_id,))
        row = c.fetchone(); conn.close()
        return bool(row and row[0] == 1)
    except: return False

def set_ban(user_id, status):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("UPDATE users SET is_banned=? WHERE user_id=?", (1 if status else 0, user_id))
        conn.commit(); conn.close()
    except: pass

def get_stats():
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        now = time.time()
        c.execute("SELECT COUNT(*) FROM users"); total = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM users WHERE last_seen > ?", (now - 300,)); online = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM users WHERE joined > ?", (now - 86400,)); today = c.fetchone()[0]
        conn.close()
        return f"📊 Юзеров: {total} | онлайн: {online} | новых: {today}"
    except Exception as e: return f"Ошибка: {e}"

def get_all_users():
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("SELECT user_id FROM users WHERE is_banned=0")
        res = [r[0] for r in c.fetchall()]; conn.close()
        return res
    except: return []

def get_cache(query, max_age=3600):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("SELECT result, timestamp FROM cache WHERE query=?", (query,))
        row = c.fetchone(); conn.close()
        if row and (time.time() - row[1] < max_age): return row[0]
    except: pass
    return None

def set_cache(query, result):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO cache (query, result, timestamp) VALUES (?, ?, ?)", (query, result, time.time()))
        conn.commit(); conn.close()
    except: pass

def clean_links(urls):
    seen = set(); out = []
    for u in urls:
        if not u: continue
        if "uddg=" in u:
            m = re.search(r'uddg=([^&"]+)', u)
            if m: u = unquote(m.group(1))
        if u.startswith("//"): u = "https:" + u
        if not u.startswith("http"): continue
        if len(u) >= 200: continue
        try: p = urlparse(u)
        except: continue
        host = (p.netloc or "").lower().replace("www.", "")
        if not host: continue
        if any(host == b or host.endswith("." + b) for b in BLOCK_DOMAINS): continue
        path = (p.path or "").lower()
        if any(path.endswith(ext) for ext in BLOCK_EXT): continue
        key = host + path
        if key in seen: continue
        seen.add(key); out.append(u)
    return out

async def fetch_ddg_lite(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://lite.duckduckgo.com/lite/?q={quote(q)}", headers=get_headers(), timeout=12) as r:
            if r.status == 200: return re.findall(r'<a[^>]+class="result-link"[^>]+href="([^"]+)"', await r.text())
    except: pass
    return []

async def fetch_ddg_html(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://html.duckduckgo.com/html/?q={quote(q)}", headers=get_headers(), timeout=12) as r:
            if r.status == 200: return re.findall(r'result__a[^>]*href="([^"]+)"', await r.text())
    except: pass
    return []

async def fetch_bing(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://www.bing.com/search?q={quote(q)}&count=30", headers=get_headers(), timeout=12) as r:
            if r.status == 200:
                html = await r.text()
                return re.findall(r'<h2><a[^>]+href="(https?://[^"]+)"', html) + re.findall(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="[^"]*tilk[^"]*"', html)
    except: pass
    return []

async def fetch_startpage(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://www.startpage.com/sp/search?query={quote(q)}", headers=get_headers(), timeout=12) as r:
            if r.status == 200: return re.findall(r'<a[^>]+class="[^"]*w-gl__result-title[^"]*"[^>]+href="(https?://[^"]+)"', await r.text())
    except: pass
    return []

async def fetch_brave(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://search.brave.com/search?q={quote(q)}", headers=get_headers(), timeout=12) as r:
            if r.status == 200: return re.findall(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="[^"]*snippet-title[^"]*"', await r.text())
    except: pass
    return []

async def fetch_mojeek(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://www.mojeek.com/search?q={quote(q)}", headers=get_headers(), timeout=12) as r:
            if r.status == 200: return re.findall(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="[^"]*title[^"]*"', await r.text())
    except: pass
    return []

async def fetch_yandex(session, q):
    try:
        await asyncio.sleep(random.uniform(0.5, 1.5))
        async with session.get(f"https://yandex.ru/search/?text={quote(q)}&lr=213", headers=get_headers({"Cookie": "yandex_gid=1"}), timeout=12) as r:
            if r.status == 200:
                raw = re.findall(r'"url":"(https?:\\/\\/[^"]+)"', await r.text())
                return [u.replace("\\/", "/") for u in raw]
    except: pass
    return []

async def fetch_searx(session, q):
    for base in ["https://searx.be", "https://searxng.site", "https://priv.au", "https://search.inetol.net"]:
        try:
            await asyncio.sleep(random.uniform(0.3, 0.8))
            async with session.get(f"{base}/search", params={"q": q, "format": "json"}, headers=get_headers(), timeout=12) as r:
                if r.status == 200:
                    data = await r.json()
                    urls = [x.get("url") for x in data.get("results", []) if x.get("url")]
                    if urls: return urls
        except: continue
    return []

async def fetch_qwant(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://api.qwant.com/v3/search/web?q={quote(q)}&count=20&locale=ru_RU&offset=0&device=desktop", headers=get_headers(), timeout=12) as r:
            if r.status == 200:
                data = await r.json()
                items = data.get("data", {}).get("result", {}).get("items", [])
                return [it.get("url") for it in items if it.get("url")]
    except: pass
    return []

async def fetch_ecosia(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://www.ecosia.org/search?q={quote(q)}", headers=get_headers(), timeout=12) as r:
            if r.status == 200: return re.findall(r'href="(https?://[^"]+)"[^>]*class="[^"]*result__link[^"]*"', await r.text())
    except: pass
    return []

async def fetch_google(session, q):
    try:
        await asyncio.sleep(random.uniform(0.6, 1.5))
        async with session.get(f"https://www.google.com/search?q={quote(q)}&num=30&hl=ru", headers=get_headers(), timeout=12) as r:
            if r.status == 200: return re.findall(r'/url\?q=(https?://[^&"]+)', await r.text())
    except: pass
    return []

async def fetch_presearch(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://presearch.com/search?q={quote(q)}", headers=get_headers(), timeout=12) as r:
            if r.status == 200: return re.findall(r'"url":"(https?://[^"]+)"', await r.text())
    except: pass
    return []

async def fetch_yep(session, q):
    try:
        await asyncio.sleep(random.uniform(0.3, 1.0))
        async with session.get(f"https://yep.com/web?q={quote(q)}", headers=get_headers(), timeout=12) as r:
            if r.status == 200: return re.findall(r'"(https?://[^"]+)"[^}]*"url"', await r.text())
    except: pass
    return []

SEARCH_ENGINES = [fetch_ddg_lite, fetch_ddg_html, fetch_bing, fetch_startpage, fetch_brave,
                  fetch_mojeek, fetch_yandex, fetch_searx, fetch_qwant, fetch_ecosia,
                  fetch_google, fetch_presearch, fetch_yep]

async def search_all(session, q, sites=None, limit=60):
    cache_key = f"s5:{q}:{','.join(sites or [])}"
    cached = get_cache(cache_key, max_age=1800)
    if cached: return cached
    tasks = [fn(session, q) for fn in SEARCH_ENGINES]
    if sites:
        for s in sites:
            tasks.append(fetch_ddg_lite(session, f"{q} site:{s}"))
            tasks.append(fetch_bing(session, f"{q} site:{s}"))
    results = await asyncio.gather(*tasks, return_exceptions=True)
    flat = []
    for r in results:
        if isinstance(r, list): flat.extend(r)
    cleaned = clean_links(flat)[:limit]
    if not cleaned:
        res = "Ничего не найдено."
    else:
        grouped = {}
        for u in cleaned:
            try: host = urlparse(u).netloc.lower().replace("www.", "")
            except: continue
            grouped.setdefault(host, []).append(u)
        lines = []
        for host, urls in grouped.items():
            lines.append(f"▸ {host}")
            for u in urls[:3]: lines.append(f"  {u}")
        res = "\n".join(lines)
    hits = search_local(q, limit=5)
    if hits:
        res += "\n📂 Локальная база:\n" + "\n".join([f"  [{s}] {r[:150]}" for s, r in hits])
    set_cache(cache_key, res)
    return res

async def hacker_target(session, domain, tool):
    try:
        async with session.get(f"https://api.hackertarget.com/{tool}/?q={quote(domain)}", timeout=15) as r:
            if r.status == 200:
                t = await r.text()
                if "error" in t.lower() or "API count exceeded" in t: return ""
                return t[:2000]
    except: pass
    return ""

async def crt_sh(session, domain):
    try:
        async with session.get(f"https://crt.sh/?q=%25.{quote(domain)}&output=json", timeout=20) as r:
            if r.status == 200:
                data = await r.json()
                names = set()
                for entry in data[:200]:
                    for n in (entry.get("name_value") or "").split("\n"):
                        n = n.strip().lower()
                        if n and "*" not in n: names.add(n)
                if names:
                    return "🔐 Поддомены (crt.sh):\n" + "\n".join(sorted(names)[:40])
    except: pass
    return ""

async def urlscan_io(session, query):
    try:
        async with session.get(f"https://urlscan.io/api/v1/search/?q={quote(query)}&size=15", timeout=15) as r:
            if r.status == 200:
                d = await r.json()
                results = d.get("results", [])
                if results:
                    lines = ["🔬 urlscan.io:"]
                    for res in results[:10]:
                        pg = res.get("page", {})
                        lines.append(f"  {pg.get('url', '')} | {pg.get('ip', '')} | {pg.get('server', '')}")
                    return "\n".join(lines)
    except: pass
    return ""

async def wayback(session, domain):
    try:
        async with session.get(f"http://web.archive.org/cdx/search/cdx?url={quote(domain)}/*&output=json&limit=15&filter=statuscode:200&collapse=urlkey", timeout=20) as r:
            if r.status == 200:
                data = await r.json()
                if len(data) > 1:
                    lines = ["📚 Wayback:"]
                    for row in data[1:15]: lines.append(f"  {row[2]} [{row[1]}]")
                    return "\n".join(lines)
    except: pass
    return ""

async def otx(session, ip_or_domain):
    try:
        is_ip = RE_IP.match(ip_or_domain) is not None
        ioc_type = "IPv4" if is_ip else "domain"
        url = "https://otx.alienvault.com/api/v1/indicators/" + ioc_type + "/" + ip_or_domain + "/general"
        async with session.get(url, timeout=15) as r:
            if r.status == 200:
                d = await r.json()
                pulses = d.get("pulse_info", {}).get("pulses", [])
                if pulses:
                    lines = ["🛰 AlienVault OTX (" + str(len(pulses)) + " пульсов):"]
                    for p in pulses[:10]:
                        lines.append("  - " + str(p.get("name", "?")) + " " + str(p.get("tags", [])[:3]))
                    return "\n".join(lines)
    except: pass
    return ""

async def threatcrowd(session, domain):
    try:
        async with session.get(f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={quote(domain)}", timeout=15) as r:
            if r.status == 200:
                d = await r.json()
                subs = d.get("subdomains", [])
                res = d.get("resolutions", [])
                lines = ["🕸 ThreatCrowd:"]
                if subs: lines.append("  Поддомены: " + ", ".join(subs[:10]))
                if res: lines.append("  Резолвы: " + ", ".join([x.get('ip_address', '') for x in res[:5]]))
                if len(lines) > 1: return "\n".join(lines)
    except: pass
    return ""

async def bgpview(session, ip):
    try:
        async with session.get(f"https://api.bgpview.io/ip/{ip}", timeout=15) as r:
            if r.status == 200:
                d = await r.json()
                data = d.get("data", {})
                prefixes = data.get("prefixes", [])
                rir = data.get("rir_allocation", {})
                lines = ["🌐 BGPView " + ip + ":"]
                if rir: lines.append("  RIR: " + str(rir.get('rir_name', '?')) + " | " + str(rir.get('country_code', '?')))
                for p in prefixes[:5]:
                    asn = p.get('asn', {})
                    lines.append("  " + str(p.get('prefix')) + " ASN" + str(asn.get('asn')) + " " + str(asn.get('name', '')))
                return "\n".join(lines)
    except: pass
    return ""

async def full_recon(session, target):
    parts = []
    hits = search_local(target, limit=10)
    if hits:
        parts.append("📂 Локальная база:\n" + "\n".join([f"  [{s}] {r[:200]}" for s, r in hits]))
    is_ip = RE_IP.match(target) is not None
    is_domain = RE_DOMAIN.match(target) is not None
    if is_domain:
        parts.append(await hacker_target(session, target, "hostsearch"))
        parts.append(await crt_sh(session, target))
        parts.append(await wayback(session, target))
        parts.append(await threatcrowd(session, target))
        parts.append(await urlscan_io(session, target))
        parts.append(await otx(session, target))
    elif is_ip:
        parts.append(await hacker_target(session, target, "reverseiplookup"))
        parts.append(await bgpview(session, target))
        parts.append(await otx(session, target))
        parts.append(await urlscan_io(session, target))
        parts.append(await shodan_ip(session, target))
    return "\n\n".join([p for p in parts if p]) or "Ничего."

async def get_ip_geo_multi(session, ip):
    out = ["🌐 IP: " + ip]
    try:
        async with session.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query,lat,lon", timeout=6) as r:
            d = await r.json()
            if d.get("status") == "success":
                out.append("IP-API: " + str(d.get('country')) + "/" + str(d.get('regionName')) + "/" + str(d.get('city')))
                out.append("  ISP: " + str(d.get('isp')) + " | Org: " + str(d.get('org')))
                out.append("  AS: " + str(d.get('as')))
    except: pass
    try:
        async with session.get(f"https://ipinfo.io/{ip}/json", timeout=6) as r:
            if r.status == 200:
                d = await r.json()
                out.append("ipinfo: " + str(d.get('country')) + "/" + str(d.get('region')) + "/" + str(d.get('city')) + " | " + str(d.get('org')))
    except: pass
    try:
        async with session.get(f"https://ipwho.is/{ip}", timeout=6) as r:
            if r.status == 200:
                d = await r.json()
                if d.get("success"):
                    conn = d.get("connection", {})
                    out.append("ipwho: " + str(d.get('country')) + "/" + str(d.get('city')) + " | " + str(conn.get('isp', '?')))
    except: pass
    db_save_ip(ip, "\n".join(out))
    return "\n".join(out)

async def whois_multi(session, domain):
    out = ["🌍 Домен: " + domain]
    try:
        import whois
        w = whois.whois(domain)
        if w:
            dn = w.domain_name
            if isinstance(dn, list): dn = dn[0] if dn else None
            out.append("Рег: " + str(w.registrar))
            out.append("Создан: " + str(w.creation_date))
            out.append("Истекает: " + str(w.expiration_date))
    except: pass
    try:
        async with session.get(f"https://rdap.org/domain/{domain}", timeout=10) as r:
            if r.status == 200:
                d = await r.json()
                out.append("RDAP статус: " + ", ".join(d.get('status', [])))
    except: pass
    try:
        import dns.resolver
        for t in ['A', 'AAAA', 'MX', 'TXT', 'NS']:
            try:
                ans = dns.resolver.resolve(domain, t)
                out.append(t + ": " + ", ".join([str(x) for x in ans][:5]))
            except: pass
    except: pass
    db_save_domain(domain, "\n".join(out), "")
    return "\n".join(out)

async def email_rep(session, email):
    out = ["📧 Email: " + email]
    try:
        async with session.get(f"https://emailrep.io/{quote(email)}", headers={"User-Agent": "OSINT-Bot"}, timeout=10) as r:
            if r.status == 200:
                d = await r.json()
                out.append("Репутация: " + str(d.get('reputation')))
                out.append("Подозрительный: " + str(d.get('suspicious')))
                out.append("Утечки: " + str(d.get('details', {}).get('breaches')))
    except: pass
    try:
        async with session.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}?truncateResponse=false", headers={"User-Agent": "OSINT-Bot"}, timeout=10) as r:
            if r.status == 200:
                data = await r.json()
                out.append("HIBP:")
                for b in data[:15]: out.append("  - " + str(b['Name']) + " (" + str(b.get('BreachDate', '?')) + ")")
            elif r.status == 404: out.append("HIBP: не найден")
    except: pass
    db_save_email(email, "\n".join(out))
    hits = search_local(email)
    if hits:
        out.append(f"📂 Локальная база ({len(hits)}):")
        for src, raw in hits: out.append(f"  [{src}] {raw[:200]}")
    return "\n".join(out)

async def phone_info(session, phone):
    clean = re.sub(r'\D', '', phone)
    out = ["📱 Телефон: " + phone]
    try:
        async with session.get(f"https://api.numlookupapi.com/v1/validate/{clean}?apikey=demo", timeout=10) as r:
            if r.status == 200:
                d = await r.json()
                out.append("Валидный: " + str(d.get('valid')))
                out.append("Страна: " + str(d.get('country_name')))
                out.append("Оператор: " + str(d.get('carrier')))
    except: pass
    db_save_phone(phone, "\n".join(out))
    hits = search_local(clean)
    if hits:
        out.append(f"📂 Локальная база ({len(hits)}):")
        for src, raw in hits: out.append(f"  [{src}] {raw[:200]}")
    return "\n".join(out)

async def fetch_tg_channel(session, channel, limit=50):
    channel = channel.replace("@", "").replace("https://t.me/", "").replace("t.me/", "")
    url = f"https://t.me/s/{channel}"
    posts = []
    try:
        async with session.get(url, headers=get_headers(), timeout=15) as r:
            if r.status != 200: return posts
            html = await r.text()
            blocks = re.findall(r'<div class="tgme_widget_message[^"]*"[^>]*data-post="([^"]+)"(.*?)(?=<div class="tgme_widget_message[^"]*"[^>]*data-post=|<div class="tgme_channel_info)', html, re.DOTALL)
            for post_id, body in blocks[:limit]:
                tm = re.search(r'datetime="([^"]+)"', body)
                date = tm.group(1) if tm else ""
                txt_m = re.search(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', body, re.DOTALL)
                txt = ""
                if txt_m:
                    txt = re.sub(r'<br\s*/?>', '\n', txt_m.group(1))
                    txt = re.sub(r'<[^>]+>', '', txt)
                    txt = re.sub(r'&[a-z]+;', ' ', txt).strip()
                pid = int(post_id.split("/")[-1]) if "/" in post_id else 0
                posts.append({"channel": channel, "post_id": pid, "date": date, "text": txt, "url": f"https://t.me/{channel}/{pid}"})
    except: pass
    return posts

def save_tg_posts(posts):
    if not posts: return 0
    conn = sqlite3.connect(DB_FILE); c = conn.cursor()
    n = 0
    for p in posts:
        try:
            c.execute("INSERT OR REPLACE INTO tg_cache (channel, post_id, date, text, url) VALUES (?, ?, ?, ?, ?)",
                      (p["channel"], p["post_id"], p["date"], p["text"], p["url"]))
            n += 1
        except: pass
    conn.commit(); conn.close()
    return n

def search_tg_cache(query, limit=20):
    conn = sqlite3.connect(DB_FILE); c = conn.cursor()
    c.execute("SELECT channel, post_id, date, text, url FROM tg_cache WHERE text LIKE ? ORDER BY post_id DESC LIMIT ?",
              (f"%{query}%", limit))
    rows = c.fetchall(); conn.close()
    return rows

async def check_username(session, username):
    cached = get_cache(f"sh5:{username}", max_age=7200)
    if cached:
        try: return json.loads(cached)
        except: pass
    found = []
    bad = ["page not found", "profile not found", "user not found", "account doesn't exist", "404 not found", "couldn't find", "no user found"]
    async def check_one(name, tpl):
        url = tpl.format(username)
        try:
            async with session.get(url, headers=get_headers(), timeout=6, allow_redirects=True) as r:
                if r.status != 200: return
                low = (await r.text()).lower()
                if any(p in low for p in bad): return
                found.append((name, url))
        except: pass
    await asyncio.gather(*[check_one(k, v) for k, v in SHERLOCK_SITES.items()])
    found.sort(key=lambda x: x[0])
    for n, u in found:
        db_save_username(username.lower(), n, u)
        db_save_entity(username.lower(), u, "профиль", n, 0.9)
    for src, raw in search_local(username, limit=5):
        found.append((f"DB:{src}", raw[:100]))
    set_cache(f"sh5:{username}", json.dumps(found))
    return found

async def shodan_ip(session, ip):
    try:
        async with session.get(f"https://internetdb.shodan.io/{ip}", timeout=10) as r:
            if r.status == 200:
                d = await r.json()
                return "🛡 Shodan " + ip + "\nПорты: " + (", ".join(map(str, d.get('ports', []))) or 'нет') + "\nCPE: " + (", ".join(d.get('cpes', [])) or 'нет') + "\nУязвимости: " + (", ".join(d.get('vulns', [])) or 'нет')
    except: pass
    return ""

async def transform_chain(session, query):
    found = await check_username(session, query)
    if not found: return "Связей не найдено."
    text = "🔗 " + query + " — " + str(len(found)) + " площадок:\n"
    for name, url in found[:12]: text += "- " + name + ": " + url + "\n"
    return text

async def search_documents(session, query, dtype):
    q = {"inn": f"{query} ИНН", "snils": f"{query} СНИЛС", "passport": f"{query} паспорт серия номер", "sudy": f"{query} судебное дело"}.get(dtype, query)
    return await search_all(session, q, ["sudact.ru", "sudrf.ru", "arbitr.ru", "fssp.gov.ru", "nalog.ru", "kad.arbitr.ru"])

async def generate_pdf_report(session, target, path):
    if not PDF_OK: return False
    sections = []
    sections.append(("Цель", target))
    sections.append(("Дата", datetime.now().strftime('%Y-%m-%d %H:%M')))
    socials = await check_username(session, target)
    if socials:
        sections.append(("Соцсети (" + str(len(socials)) + ")", "\n".join([n + ": " + u for n, u in socials])))
    recon = await full_recon(session, target)
    if recon: sections.append(("Recon", recon))
    search_res = await search_all(session, target, limit=30)
    sections.append(("Поиск", search_res))
    if RE_IP.match(target): sections.append(("IP", await get_ip_geo_multi(session, target)))
    if "@" in target and "." in target: sections.append(("Email", await email_rep(session, target)))
    if RE_PHONE.match(target): sections.append(("Телефон", await phone_info(session, target)))
    if RE_DOMAIN.match(target): sections.append(("WHOIS", await whois_multi(session, target)))
    try:
        c = canvas.Canvas(path, pagesize=A4)
        c.setFont(PDF_FONT, 16); c.drawString(50, 810, "OSINT Report")
        y = 780
        for title, body in sections:
            if y < 80: c.showPage(); y = 800
            c.setFont(PDF_FONT, 12); c.drawString(50, y, "=== " + title + " ==="); y -= 18
            c.setFont(PDF_FONT, 9)
            for line in body.split("\n"):
                if y < 60: c.showPage(); c.setFont(PDF_FONT, 9); y = 800
                c.drawString(50, y, line[:110]); y -= 12
            y -= 10
        c.save(); return True
    except: return False

def luhn_check(card_num):
    digits = [int(d) for d in card_num if d.isdigit()]
    if not digits: return False
    odd = digits[-1::-2]; even = digits[-2::-2]
    total = sum(odd)
    for d in even:
        d *= 2
        if d > 9: d -= 9
        total += d
    return total % 10 == 0

async def bin_check(session, card_num):
    card_num = re.sub(r'\D', '', card_num)
    if len(card_num) < 13: return "❌ Неполный."
    bin_num = card_num[:6]
    valid = luhn_check(card_num)
    brand = "Visa" if bin_num.startswith("4") else "MC" if bin_num[:2] in ("51","52","53","54","55") or bin_num.startswith("2") else "AmEx" if bin_num[:2] in ("34","37") else "Мир" if bin_num[:4] in ("2200","2201","2202","2203","2204") else "?"
    try:
        async with session.get(f"https://lookup.binlist.net/{bin_num}", headers={"Accept-Version": "3"}, timeout=10) as r:
            if r.status == 200:
                d = await r.json()
                return "💳 " + bin_num + "\nБанк: " + str(d.get('bank', {}).get('name', '?')) + "\nСтрана: " + str(d.get('country', {}).get('name', '?')) + "\nТип: " + str(d.get('scheme', brand)) + " (" + str(d.get('type', '?')) + ")\nLuhn: " + ('✅' if valid else '❌')
    except: pass
    return "💳 " + bin_num + "\nБренд: " + brand + "\nLuhn: " + ('✅' if valid else '❌')

def analyze_text(text):
    res = []
    phones = re.findall(r'\+?\d{10,15}', text)
    emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)
    urls = re.findall(r'https?://[^\s]+', text)
    tg = re.findall(r'@[a-zA-Z0-9_]{4,32}', text)
    ips = re.findall(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', text)
    if phones: res.append("📱 " + ", ".join(set(phones)))
    if emails: res.append("📧 " + ", ".join(set(emails)))
    if tg: res.append("✈️ " + ", ".join(set(tg)))
    if ips: res.append("🌐 " + ", ".join(set(ips)))
    if urls: res.append("🔗\n" + "\n".join(set(urls)))
    return "\n\n".join(res) if res else "Ничего."

async def process_photo(session, chat_id, file_id):
    await send(session, chat_id, "📸...")
    tmp = None
    try:
        async with session.get(f"{API}/getFile?file_id={file_id}") as r:
            fp = (await r.json())["result"]["file_path"]
        async with session.get(f"{FILE_API}/{fp}") as r:
            data = await r.read()
        with tempfile.NamedTemporaryFile(delete=False, suffix=".jpg") as f:
            f.write(data); tmp = f.name
        res = ""
        if PIL_OK:
            try:
                exif = Image.open(tmp)._getexif()
                g = {}
                for t, v in (exif or {}).items():
                    if TAGS.get(t) == 'GPSInfo':
                        for k in v: g[GPSTAGS.get(k, k)] = v[k]
                if "GPSLatitude" in g and "GPSLongitude" in g:
                    def dec(x): return float(x[0]) + float(x[1])/60 + float(x[2])/3600
                    lat, lon = dec(g["GPSLatitude"]), dec(g["GPSLongitude"])
                    if g.get("GPSLatitudeRef") == "S": lat = -lat
                    if g.get("GPSLongitudeRef") == "W": lon = -lon
                    res += "📍 " + str(lat) + "," + str(lon) + "\n"
            except: pass
        if OCR_OK and PIL_OK:
            try:
                txt = pytesseract.image_to_string(Image.open(tmp), lang="rus+eng").strip()
                if txt: res += "📝 " + txt[:500]
            except: pass
        await send(session, chat_id, res or "Ничего.")
    except Exception as e: await send(session, chat_id, "Ошибка: " + str(e))
    finally:
        if tmp and os.path.exists(tmp): os.remove(tmp)

async def send(session, chat_id, text, reply_markup=None):
    p = {"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True}
    if reply_markup: p["reply_markup"] = json.dumps(reply_markup) if isinstance(reply_markup, dict) else reply_markup
    for _ in range(3):
        try: await session.post(f"{API}/sendMessage", json=p, timeout=10); return
        except: await asyncio.sleep(1)

async def send_document(session, chat_id, path):
    try:
        with open(path, "rb") as f:
            d = aiohttp.FormData()
            d.add_field("chat_id", str(chat_id)); d.add_field("document", f)
            await session.post(f"{API}/sendDocument", data=d, timeout=60)
    except: pass

async def monitor_task(session):
    while True:
        try:
            conn = sqlite3.connect(DB_FILE); c = conn.cursor()
            c.execute("SELECT user_id, keyword FROM monitors")
            rows = c.fetchall(); conn.close()
            for uid, kw in rows:
                res = await search_all(session, f"site:t.me {kw}", limit=10)
                if "Ничего не найдено." not in res:
                    await send(session, uid, "📡 '" + kw + "':\n" + res[:1000])
                    try:
                        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
                        c.execute("DELETE FROM monitors WHERE user_id=? AND keyword=?", (uid, kw))
                        conn.commit(); conn.close()
                    except: pass
        except: pass
        await asyncio.sleep(3600)

async def cleanup_task():
    while True:
        await asyncio.sleep(86400)
        now = time.time()
        for uid in [u for u, t in last_msg_time.items() if now - t > 86400]:
            last_msg_time.pop(uid, None); spam_warnings.pop(uid, None); user_states.pop(uid, None)

async def process_message(session, msg):
    try:
        from_obj = msg.get("from") or {}
        chat_id = msg["chat"]["id"]
        user_id = from_obj.get("id", 0)
        username = from_obj.get("username", "unknown")
        if not user_id: return
        update_last_seen(user_id, username)
        now = time.time()
        if user_id != ADMIN_ID:
            if user_id in spam_warnings and now < spam_warnings[user_id]: return
            if user_id in last_msg_time and now - last_msg_time[user_id] < 0.8:
                spam_warnings[user_id] = now + 60
                await send(session, chat_id, "⚠️ Слишком быстро.")
                return
            last_msg_time[user_id] = now
        if is_banned(user_id): await send(session, chat_id, "⛔"); return
        text = msg.get("text", "").strip()

        if user_id == ADMIN_ID:
            if text == "/stats": await send(session, chat_id, get_stats()); return
            if text == "/dbstats": await send(session, chat_id, get_db_stats()); return
            if text.startswith("/dbsearch "): await send(session, chat_id, db_search_all(text[10:].strip())); return
            if text.startswith("/import "):
                path = text.replace("/import ", "").strip()
                if path.endswith("usernames.txt"):
                    n = db_import_usernames_file(path)
                else:
                    n = db_import_leaks_file(path)
                await send(session, chat_id, "✅ Импортировано " + str(n) + " из " + path); return
            if text.startswith("/export "):
                table = text.replace("/export ", "").strip()
                data = db_export_table(table)
                fn = f"{table}_{chat_id}.json"
                with open(fn, "w", encoding="utf-8") as fp: fp.write(data)
                await send_document(session, chat_id, fn); os.remove(fn)
                return
            if text.startswith("/broadcast "):
                b = text.replace("/broadcast ", "")
                users = get_all_users(); cnt = 0
                for u in users:
                    try: await session.post(f"{API}/sendMessage", json={"chat_id": u, "text": b}, timeout=5); cnt += 1
                    except: pass
                await send(session, chat_id, "✅ " + str(cnt) + "/" + str(len(users))); return
            if text.startswith("/ban "):
                try: set_ban(int(text.split()[1]), True); await send(session, chat_id, "✅")
                except: pass
                return
            if text.startswith("/unban "):
                try: set_ban(int(text.split()[1]), False); await send(session, chat_id, "✅")
                except: pass
                return

        if "photo" in msg: return await process_photo(session, chat_id, msg["photo"][-1]["file_id"])
        if not text: return
        state = user_states.get(chat_id)

        if text in ("ℹ️ Помощь", "/start"):
            user_states[chat_id] = None
            await send(session, chat_id, "OSINT v15\n/user /phone /search /ip /check /leak /whois /bin /doc /transform /shodan /monitor /json /pdf /tg /recon\n\nАдмин: /dbstats /dbsearch /import /export", main_keyboard())
            return

        if text == "👤 Поиск по нику": user_states[chat_id] = "user"; await send(session, chat_id, "Ник:"); return
        if text == "📱 Поиск по номеру": user_states[chat_id] = "phone"; await send(session, chat_id, "Номер:"); return
        if text == "🔍 Поиск в сети": user_states[chat_id] = "search"; await send(session, chat_id, "Запрос:"); return
        if text == "🌐 IP Инфо": user_states[chat_id] = "ip"; await send(session, chat_id, "IP:"); return
        if text == "🕵️ Анализ текста": user_states[chat_id] = "check"; await send(session, chat_id, "Текст:"); return
        if text == "📧 Утечки": user_states[chat_id] = "leak"; await send(session, chat_id, "Email:"); return
        if text == "🌍 WHOIS": user_states[chat_id] = "whois"; await send(session, chat_id, "Домен:"); return
        if text == "💳 Карта (полный)": user_states[chat_id] = "card"; await send(session, chat_id, "Номер:"); return
        if text == "📦 JSON Экспорт": user_states[chat_id] = "json"; await send(session, chat_id, "Цель:"); return
        if text == "🔗 Трансформация": user_states[chat_id] = "transform"; await send(session, chat_id, "Ник:"); return
        if text == "🛡 Shodan IP": user_states[chat_id] = "shodan"; await send(session, chat_id, "IP:"); return
        if text == "📄 PDF Отчет": user_states[chat_id] = "pdf"; await send(session, chat_id, "Цель:"); return
        if text == "📡 TG Кэш": user_states[chat_id] = "tg_fetch"; await send(session, chat_id, "Канал (@name) или \"запрос\":"); return
        if text == "🕸 SpiderFoot/OTX": user_states[chat_id] = "recon"; await send(session, chat_id, "Домен или IP:"); return
        if text == "📝 Документы": user_states[chat_id] = None; await send(session, chat_id, "Тип:", doc_keyboard()); return
        if text in ["Поиск по ИНН", "Поиск по СНИЛС", "Поиск по паспорту", "Судебные дела"]:
            dtype = "inn" if "ИНН" in text else "snils" if "СНИЛС" in text else "passport" if "паспорт" in text else "sudy"
            user_states[chat_id] = f"doc_{dtype}"; await send(session, chat_id, "Данные:"); return
        if text == "⬅️ Назад в меню": user_states[chat_id] = None; await send(session, chat_id, "Меню:", main_keyboard()); return

        if state:
            user_states[chat_id] = None
            if state == "user":
                await send(session, chat_id, "🔎...")
                f = await check_username(session, text)
                await send(session, chat_id, "👤 " + text + "\n\n" + ("\n".join(["✅ " + n + ": " + u for n, u in f]) if f else "Ничего."))
            elif state == "phone":
                await send(session, chat_id, "🔍...")
                clean = re.sub(r'\D', '', text)
                ph_info = await phone_info(session, text)
                phone_res = await search_all(session, '"' + clean + '"', ['vk.com', 'ok.ru', 'avito.ru'])
                await send(session, chat_id, "📱 " + text + "\n\n" + ph_info + "\n\n" + phone_res)
            elif state == "search":
                await send(session, chat_id, "🔍...")
                search_res = await search_all(session, text)
                await send(session, chat_id, "🔗 " + text + "\n\n" + search_res)
            elif state == "ip":
                await send(session, chat_id, "🌐...")
                await send(session, chat_id, await get_ip_geo_multi(session, text))
            elif state == "check": await send(session, chat_id, "🕵️ " + analyze_text(text))
            elif state == "leak":
                await send(session, chat_id, "📧...")
                await send(session, chat_id, await email_rep(session, text))
            elif state == "whois":
                await send(session, chat_id, "🌍...")
                await send(session, chat_id, await whois_multi(session, text))
            elif state == "card": await send(session, chat_id, await bin_check(session, text))
            elif state == "shodan": await send(session, chat_id, await shodan_ip(session, text))
            elif state == "transform":
                await send(session, chat_id, "🔗...")
                await send(session, chat_id, await transform_chain(session, text))
            elif state == "recon":
                await send(session, chat_id, "🕸 Recon...")
                await send(session, chat_id, await full_recon(session, text))
            elif state == "pdf":
                await send(session, chat_id, "📄...")
                fn = f"report_{chat_id}.pdf"
                ok = await generate_pdf_report(session, text, fn)
                if ok:
                    await send_document(session, chat_id, fn); os.remove(fn)
                else: await send(session, chat_id, "❌")
            elif state == "tg_fetch":
                if text.startswith('"') or text.startswith("'"):
                    q = text.strip('"\'')
                    rows = search_tg_cache(q)
                    if rows:
                        msg = "📡 Кэш (" + str(len(rows)) + "):\n\n"
                        for ch, pid, dt, txt, url in rows[:15]: msg += "@" + ch + " [" + dt[:10] + "]\n" + txt[:200] + "\n" + url + "\n\n"
                        await send(session, chat_id, msg)
                    else: await send(session, chat_id, "Пусто.")
                else:
                    await send(session, chat_id, "📡 @" + text + "...")
                    posts = await fetch_tg_channel(session, text, limit=100)
                    n = save_tg_posts(posts)
                    if n:
                        msg = "✅ " + str(n) + " постов\n\nПоследние 5:\n\n"
                        for p in posts[:5]: msg += "[" + p['date'][:10] + "] " + p['text'][:200] + "\n" + p['url'] + "\n\n"
                        await send(session, chat_id, msg)
                    else: await send(session, chat_id, "❌")
            elif state == "json":
                f = await check_username(session, text)
                data = {"target": text, "socials": [{"name": n, "url": u} for n, u in f], "timestamp": datetime.now().isoformat()}
                fn = f"data_{chat_id}.json"
                with open(fn, "w", encoding="utf-8") as fp: json.dump(data, fp, ensure_ascii=False, indent=2)
                await send_document(session, chat_id, fn); os.remove(fn)
            elif state.startswith("doc_"):
                dtype = state.replace("doc_", "")
                await send(session, chat_id, "📝 " + text + "\n\n" + await search_documents(session, text, dtype))
            return

        if not text.startswith("/"): return
        parts = text.split(maxsplit=1)
        cmd, arg = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")

        if cmd == "/user" and arg:
            await send(session, chat_id, "🔎...")
            f = await check_username(session, arg)
            await send(session, chat_id, "👤 " + arg + "\n\n" + ("\n".join(["✅ " + n + ": " + u for n, u in f]) if f else "Ничего."))
        elif cmd == "/ip" and arg: await send(session, chat_id, await get_ip_geo_multi(session, arg))
        elif cmd == "/check" and arg: await send(session, chat_id, "🕵️ " + analyze_text(arg))
        elif cmd == "/search" and arg:
            search_res = await search_all(session, arg)
            await send(session, chat_id, "🔗 " + arg + "\n\n" + search_res)
        elif cmd == "/phone" and arg:
            clean = re.sub(r'\D', '', arg)
            ph_info = await phone_info(session, arg)
            phone_res = await search_all(session, '"' + clean + '"', ['vk.com', 'ok.ru', 'avito.ru'])
            await send(session, chat_id, "📱 " + arg + "\n\n" + ph_info + "\n\n" + phone_res)
        elif cmd == "/leak" and arg: await send(session, chat_id, await email_rep(session, arg))
        elif cmd == "/whois" and arg: await send(session, chat_id, await whois_multi(session, arg))
        elif cmd == "/bin" and arg: await send(session, chat_id, await bin_check(session, arg))
        elif cmd == "/shodan" and arg: await send(session, chat_id, await shodan_ip(session, arg))
        elif cmd == "/recon" and arg: await send(session, chat_id, await full_recon(session, arg))
        elif cmd == "/pdf" and arg:
            await send(session, chat_id, "📄...")
            fn = f"report_{chat_id}.pdf"
            ok = await generate_pdf_report(session, arg, fn)
            if ok:
                await send_document(session, chat_id, fn); os.remove(fn)
            else: await send(session, chat_id, "❌")
        elif cmd == "/tg" and arg:
            if arg.startswith('"'):
                rows = search_tg_cache(arg.strip('"'))
                if rows:
                    msg = "📡 " + str(len(rows)) + ":\n\n"
                    for ch, pid, dt, txt, url in rows[:15]: msg += "@" + ch + " [" + dt[:10] + "]\n" + txt[:200] + "\n" + url + "\n\n"
                    await send(session, chat_id, msg)
                else: await send(session, chat_id, "Пусто.")
            else:
                posts = await fetch_tg_channel(session, arg, limit=100)
                n = save_tg_posts(posts)
                await send(session, chat_id, ("✅ " + str(n) + " постов") if n else "❌")
        elif cmd == "/doc" and arg: await send(session, chat_id, "📝 " + arg + "\n\n" + await search_documents(session, arg, 'general'))
        elif cmd == "/transform" and arg:
            await send(session, chat_id, "🔗...")
            await send(session, chat_id, await transform_chain(session, arg))
        elif cmd == "/monitor" and arg:
            try:
                conn = sqlite3.connect(DB_FILE); c = conn.cursor()
                c.execute("INSERT INTO monitors (user_id, keyword) VALUES (?, ?)", (user_id, arg))
                conn.commit(); conn.close()
                await send(session, chat_id, "📡 '" + arg + "' включен.")
            except: await send(session, chat_id, "❌")
        elif cmd == "/json" and arg:
            f = await check_username(session, arg)
            data = {"target": arg, "socials": [{"name": n, "url": u} for n, u in f], "timestamp": datetime.now().isoformat()}
            fn = f"data_{chat_id}.json"
            with open(fn, "w", encoding="utf-8") as fp: json.dump(data, fp, ensure_ascii=False, indent=2)
            await send_document(session, chat_id, fn); os.remove(fn)
        elif cmd == "/ping": await send(session, chat_id, "🏓")
    except Exception as e:
        print(f"[ERR] {e}")

async def start_web_server():
    from aiohttp import web
    app = web.Application()
    app.router.add_get("/", lambda r: web.Response(text="alive"))
    runner = web.AppRunner(app)
    await runner.setup()
    port = int(os.environ.get("PORT", 10000))
    await web.TCPSite(runner, "0.0.0.0", port).start()

async def main():
    init_db()
    load_local_db()
    if not TOKEN: print("BOT_TOKEN не задан"); return
    asyncio.create_task(start_web_server())
    asyncio.create_task(cleanup_task())
    offset = 0
    connector = aiohttp.TCPConnector(resolver=GaiResolver(), family=socket.AF_INET)
    async with aiohttp.ClientSession(connector=connector) as session:
        asyncio.create_task(monitor_task(session))
        while True:
            try:
                async with session.get(f"{API}/getUpdates", params={"offset": offset, "timeout": 30}, timeout=35) as r:
                    data = await r.json()
                    for upd in data.get("result", []):
                        offset = upd["update_id"] + 1
                        if "message" in upd: asyncio.create_task(process_message(session, upd["message"]))
            except Exception as e:
                print(f"poll: {e}"); await asyncio.sleep(3)

if __name__ == "__main__":
    asyncio.run(main())
