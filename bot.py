import asyncio, aiohttp, sqlite3, os, re, json, time, socket, random, tempfile
from urllib.parse import quote, unquote, urlparse
from datetime import datetime

TOKEN = os.environ.get("BOT_TOKEN", "")
ADMIN_ID = 5976578763
API = f"https://api.telegram.org/bot{TOKEN}"
FILE_API = f"https://api.telegram.org/file/bot{TOKEN}"
DB_FILE = "osint_bot.db"

class GaiResolver(aiohttp.abc.AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
        return [{"hostname": host, "host": i[4][0], "port": port, "family": i[0], "proto": i[2], "flags": socket.AI_NUMERICHOST} for i in infos]
    async def close(self): pass

socket.setdefaulttimeout(15)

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
        [{"text": "🔗 Трансформация"}, {"text": "🛡 Shodan IP"}, {"text": "ℹ️ Помощь"}]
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
    conn.commit(); conn.close()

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
    for base in ["https://searx.be", "https://searxng.site", "https://priv.au"]:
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

SEARCH_ENGINES = [fetch_ddg_lite, fetch_ddg_html, fetch_bing, fetch_startpage, fetch_brave, fetch_mojeek, fetch_yandex, fetch_searx, fetch_qwant]

async def search_all(session, q, sites=None, limit=50):
    cache_key = f"s3:{q}:{','.join(sites or [])}"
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
    set_cache(cache_key, res)
    return res

async def check_username(session, username):
    cached = get_cache(f"sh3:{username}", max_age=7200)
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
    set_cache(f"sh3:{username}", json.dumps(found))
    return found

async def shodan_ip(session, ip):
    try:
        async with session.get(f"https://internetdb.shodan.io/{ip}", timeout=10) as r:
            if r.status == 200:
                d = await r.json()
                return f"🛡 {ip}\nПорты: {', '.join(map(str, d.get('ports', []))) or 'нет'}\nCPE: {', '.join(d.get('cpes', [])) or 'нет'}\nУязвимости: {', '.join(d.get('vulns', [])) or 'нет'}"
    except: pass
    return "Shodan недоступен."

async def transform_chain(session, query):
    found = await check_username(session, query)
    if not found: return "Связей не найдено."
    text = f"🔗 {query} — {len(found)} площадок:\n"
    for name, url in found[:8]: text += f"- {name}: {url}\n"
    text += "\nПоиск по URL:\n"
    for _, u in found[:2]:
        res = await search_all(session, u, limit=15)
        text += f"\n{u}:\n{res[:400]}\n"
    return text

async def search_documents(session, query, dtype):
    q = {"inn": f"{query} ИНН", "snils": f"{query} СНИЛС", "passport": f"{query} паспорт серия номер", "sudy": f"{query} судебное дело"}.get(dtype, query)
    return await search_all(session, q, ["sudact.ru", "sudrf.ru", "arbitr.ru", "fssp.gov.ru", "nalog.ru", "kad.arbitr.ru"])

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
    if len(card_num) < 13: return "❌ Неполный номер."
    bin_num = card_num[:6]
    brand = "Visa" if bin_num.startswith("4") else "Mastercard" if bin_num[:2] in ("51","52","53","54","55") or bin_num.startswith("2") else "AmEx" if bin_num[:2] in ("34","37") else "Discover" if bin_num.startswith("6") else "Мир" if bin_num[:4] in ("2200","2201","2202","2203","2204") else "?"
    valid = luhn_check(card_num)
    try:
        async with session.get(f"https://lookup.binlist.net/{bin_num}", headers={"Accept-Version": "3"}, timeout=10) as r:
            if r.status == 200:
                d = await r.json()
                return f"💳 {bin_num}\nБанк: {d.get('bank', {}).get('name', '?')}\nСтрана: {d.get('country', {}).get('name', '?')}\nТип: {d.get('scheme', brand)} ({d.get('type', '?')})\nLuhn: {'✅' if valid else '❌'}"
    except: pass
    return f"💳 {bin_num}\nБренд: {brand}\nLuhn: {'✅' if valid else '❌'}"

def analyze_text(text):
    res = []
    phones = re.findall(r'\+?\d{10,15}', text)
    emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)
    urls = re.findall(r'https?://[^\s]+', text)
    tg = re.findall(r'@[a-zA-Z0-9_]{4,32}', text)
    if phones: res.append(f"📱 {', '.join(set(phones))}")
    if emails: res.append(f"📧 {', '.join(set(emails))}")
    if tg: res.append(f"✈️ {', '.join(set(tg))}")
    if urls: res.append("🔗\n" + "\n".join(set(urls)))
    return "\n\n".join(res) if res else "Ничего."

async def get_ip_info(session, ip):
    try:
        async with session.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,as,query,lat,lon,org", timeout=6) as r:
            d = await r.json()
            if d.get("status") == "success": return d
    except: pass
    return None

async def check_leaks(session, email):
    res = ""
    try:
        async with session.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}?truncateResponse=false", headers={"User-Agent": "OSINT-Bot"}, timeout=10) as r:
            if r.status == 200:
                data = await r.json()
                res = "🚨 HIBP:\n" + "\n".join([f"- {b['Name']} ({b.get('BreachDate', '?')})" for b in data[:10]])
            elif r.status == 404: res = "✅ Не найден."
    except: pass
    return res or "✅ Утечек нет."

async def get_whois_info(domain):
    try:
        import whois
        w = whois.whois(domain)
        if not w: return "Не найден."
        dn = w.domain_name
        if isinstance(dn, list): dn = dn[0] if dn else None
        if not dn: return "Не найден."
        return f"🌍 {dn}\nРег: {w.registrar}\nСоздан: {w.creation_date}\nИстекает: {w.expiration_date}\nСтрана: {w.country}"
    except Exception as e: return f"Ошибка: {e}"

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
        try:
            from PIL import Image
            from PIL.ExifTags import TAGS, GPSTAGS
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
                res += f"📍 {lat},{lon}\nhttps://maps.google.com/?q={lat},{lon}\n"
        except: pass
        try:
            import pytesseract
            from PIL import Image
            txt = pytesseract.image_to_string(Image.open(tmp), lang="rus+eng").strip()
            if txt: res += f"📝 {txt[:500]}"
        except: pass
        await send(session, chat_id, res or "Ничего.")
    except Exception as e: await send(session, chat_id, f"Ошибка: {e}")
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
            await session.post(f"{API}/sendDocument", data=d, timeout=30)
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
                    await send(session, uid, f"📡 '{kw}':\n{res[:1000]}")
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
        if is_banned(user_id): await send(session, chat_id, "⛔ Забанен."); return
        text = msg.get("text", "").strip()

        if user_id == ADMIN_ID:
            if text == "/stats": await send(session, chat_id, get_stats()); return
            if text.startswith("/broadcast "):
                b = text.replace("/broadcast ", "")
                users = get_all_users(); cnt = 0
                for u in users:
                    try: await session.post(f"{API}/sendMessage", json={"chat_id": u, "text": b}, timeout=5); cnt += 1
                    except: pass
                await send(session, chat_id, f"✅ {cnt}/{len(users)}"); return
            if text.startswith("/ban "):
                try: set_ban(int(text.split()[1]), True); await send(session, chat_id, "✅")
                except: await send(session, chat_id, "❌")
                return
            if text.startswith("/unban "):
                try: set_ban(int(text.split()[1]), False); await send(session, chat_id, "✅")
                except: await send(session, chat_id, "❌")
                return

        if "photo" in msg: return await process_photo(session, chat_id, msg["photo"][-1]["file_id"])
        if not text: return
        state = user_states.get(chat_id)

        if text in ("ℹ️ Помощь", "/start"):
            user_states[chat_id] = None
            await send(session, chat_id, "OSINT Bot\n/user /phone /search /ip /check /leak /whois /bin /doc /transform /shodan /monitor /json /pdf", main_keyboard())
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
                await send(session, chat_id, f"👤 {text}\n\n" + ("\n".join([f"✅ {n}: {u}" for n, u in f]) if f else "Ничего."))
            elif state == "phone":
                await send(session, chat_id, "🔍...")
                clean = re.sub(r'\D', '', text)
                phone_res = await search_all(session, '"' + clean + '"', ['vk.com', 'ok.ru', 'avito.ru'])
                await send(session, chat_id, f"📱 {text}\n\n{phone_res}")
            elif state == "search":
                await send(session, chat_id, "🔍...")
                await send(session, chat_id, f"🔗 {text}\n\n{await search_all(session, text)}")
            elif state == "ip":
                d = await get_ip_info(session, text)
                await send(session, chat_id, f"🌐 {d.get('query')}\n{d.get('country')} / {d.get('city')}\n{d.get('isp')}\n{d.get('org')}" if d else "❌")
            elif state == "check": await send(session, chat_id, f"🕵️ {analyze_text(text)}")
            elif state == "leak": await send(session, chat_id, f"📧 {text}\n\n{await check_leaks(session, text)}")
            elif state == "whois": await send(session, chat_id, await get_whois_info(text))
            elif state == "card": await send(session, chat_id, await bin_check(session, text))
            elif state == "shodan": await send(session, chat_id, await shodan_ip(session, text))
            elif state == "transform":
                await send(session, chat_id, "🔗...")
                await send(session, chat_id, await transform_chain(session, text))
            elif state == "json":
                f = await check_username(session, text)
                data = {"target": text, "socials": [{"name": n, "url": u} for n, u in f], "timestamp": datetime.now().isoformat()}
                fn = f"data_{chat_id}.json"
                with open(fn, "w", encoding="utf-8") as fp: json.dump(data, fp, ensure_ascii=False, indent=2)
                await send_document(session, chat_id, fn); os.remove(fn)
            elif state.startswith("doc_"):
                dtype = state.replace("doc_", "")
                await send(session, chat_id, f"📝 {text}\n\n{await search_documents(session, text, dtype)}")
            return

        if not text.startswith("/"): return
        parts = text.split(maxsplit=1)
        cmd, arg = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")

        if cmd == "/user" and arg:
            await send(session, chat_id, "🔎...")
            f = await check_username(session, arg)
            await send(session, chat_id, f"👤 {arg}\n\n" + ("\n".join([f"✅ {n}: {u}" for n, u in f]) if f else "Ничего."))
        elif cmd == "/ip" and arg:
            d = await get_ip_info(session, arg)
            await send(session, chat_id, f"🌐 {d.get('query')}\n{d.get('country')} / {d.get('city')}\n{d.get('isp')}" if d else "❌")
        elif cmd == "/check" and arg: await send(session, chat_id, f"🕵️ {analyze_text(arg)}")
        elif cmd == "/search" and arg:
            search_res = await search_all(session, arg)
            await send(session, chat_id, f"🔗 {arg}\n\n{search_res}")
        elif cmd == "/phone" and arg:
            clean = re.sub(r'\D', '', arg)
            phone_res = await search_all(session, '"' + clean + '"', ['vk.com', 'ok.ru', 'avito.ru'])
            await send(session, chat_id, f"📱 {arg}\n\n{phone_res}")
        elif cmd == "/leak" and arg: await send(session, chat_id, f"📧 {arg}\n\n{await check_leaks(session, arg)}")
        elif cmd == "/whois" and arg: await send(session, chat_id, await get_whois_info(arg))
        elif cmd == "/bin" and arg: await send(session, chat_id, await bin_check(session, arg))
        elif cmd == "/shodan" and arg: await send(session, chat_id, await shodan_ip(session, arg))
        elif cmd == "/doc" and arg: await send(session, chat_id, f"📝 {arg}\n\n{await search_documents(session, arg, 'general')}")
        elif cmd == "/transform" and arg:
            await send(session, chat_id, "🔗...")
            await send(session, chat_id, await transform_chain(session, arg))
        elif cmd == "/monitor" and arg:
            try:
                conn = sqlite3.connect(DB_FILE); c = conn.cursor()
                c.execute("INSERT INTO monitors (user_id, keyword) VALUES (?, ?)", (user_id, arg))
                conn.commit(); conn.close()
                await send(session, chat_id, f"📡 '{arg}' включен.")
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
    print(f"Web on {port}")

async def main():
    init_db()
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
