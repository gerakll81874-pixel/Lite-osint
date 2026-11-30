import asyncio, aiohttp, sqlite3, os, re, json, time, socket, random, tempfile, sys, math
from urllib.parse import quote, unquote
from datetime import datetime
from PIL import Image, ImageDraw, ImageFont
from PIL.ExifTags import TAGS, GPSTAGS
from aiohttp import web
import pytesseract
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
import whois

try:
    pdfmetrics.registerFont(TTFont('DejaVu', '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'))
    PDF_FONT = 'DejaVu'
except:
    PDF_FONT = 'Helvetica'

class GaiResolver(aiohttp.abc.AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
        return [{"hostname": host, "host": i[4][0], "port": port,
                 "family": i[0], "proto": i[2],
                 "flags": socket.AI_NUMERICHOST} for i in infos]
    async def close(self): pass

socket.setdefaulttimeout(15)
TOKEN = os.environ.get("BOT_TOKEN", "")
API = f"https://api.telegram.org/bot{TOKEN}"
FILE_API = f"https://api.telegram.org/file/bot{TOKEN}"
ADMIN_ID = 5976578763
DB_FILE = "osint_bot.db"
LEAK_FILE = "leaks.txt"

PARTNER_LINKS = [
    {"name": "🛒 Магазин одежды", "url": "https://t.me/clothesbystock_bot?start=_tgr_JDmL7Pg4OTRi"},
    {"name": "🏎 Mini F1", "url": "https://t.me/miniF1_bot?start=_tgr_wnQzZo01ODli"},
    {"name": "🎁 Giftonite", "url": "https://t.me/GiftoniteBot?start=_tgr_02rw4sI5YTA6"},
    {"name": "🏟 Fan Connect", "url": "https://t.me/FanConnect_bot?start=_tgr_cOB2KIgyYThi"},
]

SHERLOCK_SITES = {
    "GitHub": "https://github.com/{}", "VK": "https://vk.com/{}", "Instagram": "https://www.instagram.com/{}/",
    "TikTok": "https://www.tiktok.com/@{}", "Telegram": "https://t.me/{}", "Twitter": "https://twitter.com/{}",
    "Reddit": "https://www.reddit.com/user/{}", "Steam": "https://steamcommunity.com/id/{}",
    "Twitch": "https://www.twitch.tv/{}", "Pinterest": "https://www.pinterest.com/{}/",
    "Pastebin": "https://pastebin.com/u/{}", "Flickr": "https://www.flickr.com/people/{}",
    "SoundCloud": "https://soundcloud.com/{}", "YouTube": "https://www.youtube.com/@{}",
    "DockerHub": "https://hub.docker.com/u/{}", "Medium": "https://medium.com/@{}",
    "Behance": "https://www.behance.net/{}", "Dribbble": "https://dribbble.com/{}",
    "DeviantArt": "https://www.deviantart.com/{}", "AboutMe": "https://about.me/{}"
}

user_states = {}
last_msg_time = {}
spam_warnings = {}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
]

def get_headers():
    return {"User-Agent": random.choice(USER_AGENTS), "Accept-Language": "ru,en;q=0.9"}

def main_keyboard():
    return {"keyboard": [
        [{"text": "👤 Поиск по нику"}, {"text": "📱 Поиск по номеру"}],
        [{"text": "🔍 Поиск в сети"}, {"text": "🌐 IP Инфо"}],
        [{"text": "🕸 Граф (картинка)"}, {"text": "📄 PDF Отчет"}],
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

def sub_keyboard():
    kb = [[{"text": l["name"], "url": l["url"]}] for l in PARTNER_LINKS]
    kb.append([{"text": "✅ Я подписался", "callback_data": "check_sub"}])
    return {"inline_keyboard": kb}

def init_db():
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute('CREATE TABLE IF NOT EXISTS cache (query TEXT PRIMARY KEY, result TEXT, timestamp REAL)')
        c.execute('CREATE TABLE IF NOT EXISTS links (source TEXT, target TEXT, type TEXT, timestamp REAL)')
        c.execute('''CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY, 
            username TEXT, 
            joined REAL, 
            last_seen REAL, 
            is_banned INTEGER DEFAULT 0
        )''')
        c.execute('CREATE TABLE IF NOT EXISTS monitors (user_id INTEGER, keyword TEXT)')
        conn.commit(); conn.close()
    except Exception as e: print(f"[DB ERR] {e}")

def update_last_seen(user_id, username):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        now = time.time()
        c.execute("INSERT INTO users (user_id, username, joined, last_seen) VALUES (?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET username=?, last_seen=?", 
                  (user_id, username, now, now, username, now))
        conn.commit(); conn.close()
    except: pass

def is_banned(user_id):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("SELECT is_banned FROM users WHERE user_id=?", (user_id,))
        row = c.fetchone(); conn.close()
        return row and row[0] == 1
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
        return f"📊 Статистика:\n👥 Всего юзеров: {total}\n🟢 Онлайн (5 мин): {online}\n🆕 Новых за 24ч: {today}"
    except: return "Ошибка статистики."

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
        return row[0] if row and (time.time() - row[1] < max_age) else None
    except: return None

def set_cache(query, result):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO cache (query, result, timestamp) VALUES (?, ?, ?)", (query, result, time.time()))
        conn.commit(); conn.close()
    except: pass

def add_link(source, target, link_type):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT INTO links (source, target, type, timestamp) VALUES (?, ?, ?, ?)", (source, target, link_type, time.time()))
        conn.commit(); conn.close()
    except: pass

def get_graph_data(query):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("SELECT target, type FROM links WHERE source=?", (query,))
        rows = c.fetchall(); conn.close()
        return rows
    except: return []

def clean_links(urls):
    bad = ["duckduckgo.com", "bing.com", "google.com", "yandex", "s.yimg.com", ".css", ".js", ".png", ".jpg", ".svg", ".ico"]
    out = []
    for u in urls:
        if "uddg=" in u:
            m = re.search(r'uddg=([^&"]+)', u)
            if m: u = unquote(m.group(1))
        if any(b in u for b in bad) or len(u) >= 150: continue
        if u.startswith("//"): u = "https:" + u
        if u.startswith("http"): out.append(u)
    return list(dict.fromkeys(out))[:3]

async def fetch_ddg(session, q):
    try:
        await asyncio.sleep(random.uniform(0.5, 1.5))
        async with session.get(f"https://html.duckduckgo.com/html/?q={quote(q)}", headers=get_headers(), timeout=10) as r:
            if r.status == 200: return re.findall(r'result__a[^>]*href="([^"]+)"', await r.text())
    except: pass
    return []

async def fetch_bing(session, q):
    try:
        await asyncio.sleep(random.uniform(0.5, 1.5))
        async with session.get(f"https://www.bing.com/search?q={quote(q)}", headers=get_headers(), timeout=10) as r:
            if r.status == 200: return re.findall(r'href="(https?://[^"]+)"', await r.text())
    except: pass
    return []

async def fetch_google(session, q):
    try:
        await asyncio.sleep(random.uniform(0.5, 1.5))
        async with session.get(f"https://www.google.com/search?q={quote(q)}&num=10", headers=get_headers(), timeout=10) as r:
            if r.status == 200: return re.findall(r'/url\?q=(https?://[^&"]+)', await r.text())
    except: pass
    return []

async def fetch_yahoo(session, q):
    try:
        await asyncio.sleep(random.uniform(0.5, 1.5))
        async with session.get(f"https://search.yahoo.com/search?p={quote(q)}", headers=get_headers(), timeout=10) as r:
            if r.status == 200: return re.findall(r'href="(https?://[^"]+)"', await r.text())
    except: pass
    return []

async def search_all(session, q, sites=None):
    cached = get_cache(f"search:{q}")
    if cached: return cached
    
    tasks = [
        fetch_ddg(session, q), 
        fetch_bing(session, q),
        fetch_google(session, q),
        fetch_yahoo(session, q)
    ]
    
    if sites:
        for s in sites:
            tasks.append(fetch_ddg(session, f"{q} site:{s}"))
            tasks.append(fetch_bing(session, f"{q} site:{s}"))
            
    results = await asyncio.gather(*tasks)
    cleaned = clean_links([i for sub in results for i in sub])
    res = "\n".join(cleaned) if cleaned else "Ничего не найдено."
    if cleaned: set_cache(f"search:{q}", res)
    return res

async def check_username(session, username):
    cached = get_cache(f"sherlock:{username}")
    if cached: return json.loads(cached)
    found = []
    async def check_one(name, url_template):
        url = url_template.format(username)
        try:
            async with session.get(url, headers=get_headers(), timeout=5, allow_redirects=True) as r:
                if r.status == 200:
                    found.append((name, url)); add_link(username, url, name)
        except: pass
    await asyncio.gather(*[check_one(k, v) for k, v in SHERLOCK_SITES.items()])
    found.sort(key=lambda x: x[0])
    set_cache(f"sherlock:{username}", json.dumps(found))
    return found

async def shodan_ip(session, ip):
    try:
        async with session.get(f"https://internetdb.shodan.io/{ip}", timeout=10) as r:
            if r.status == 200:
                d = await r.json()
                ports = ", ".join(map(str, d.get("ports", [])))
                cpes = ", ".join(d.get("cpes", []))
                vulns = ", ".join(d.get("vulns", []))
                res = f"🛡 Shodan для {ip}:\n"
                res += f"🌐 Открытые порты: {ports if ports else 'Нет'}\n"
                res += f"🖥 CPEs: {cpes if cpes else 'Нет'}\n"
                res += f"⚠️ Уязвимости: {vulns if vulns else 'Нет'}"
                return res
    except: pass
    return "Не удалось получить данные Shodan."

async def transform_chain(session, query):
    found = await check_username(session, query)
    if not found:
        return "Связей не найдено.", []
    text = f"🔗 Трансформация для {query}:\n\n1️⃣ Найдено на площадках:\n"
    for name, url in found[:5]:
        text += f"- {name}\n"
    
    text += "\n2️⃣ Поиск по найденным URL:\n"
    urls_to_check = [u for n, u in found[:2]]
    search_res = ""
    for u in urls_to_check:
        res = await search_all(session, u)
        search_res += f"По {u}:\n{res[:300]}\n\n"
    
    text += search_res
    return text, found

async def search_documents(session, query, dtype):
    if dtype == "inn": q = f"{query} ИНН"
    elif dtype == "snils": q = f"{query} СНИЛС"
    elif dtype == "passport": q = f"{query} паспорт"
    elif dtype == "sudy": q = f"{query} судебное дело"
    else: q = query
    
    sites = ["sudact.ru", "sudrf.ru", "arbitr.ru", "fssp.gov.ru", "nalog.ru"]
    return await search_all(session, q, sites)

def luhn_check(card_num):
    digits = [int(d) for d in card_num if d.isdigit()]
    odd = digits[-1::-2]
    even = digits[-2::-2]
    total = sum(odd)
    for d in even:
        d *= 2
        if d > 9: d -= 9
        total += d
    return total % 10 == 0

async def bin_check(session, card_num):
    card_num = re.sub(r'\D', '', card_num)
    if len(card_num) < 13: return "❌ Введи полный номер карты (16 цифр)."
    bin_num = card_num[:6]
    brand = "Неизвестно"
    if bin_num.startswith("4"): brand = "Visa"
    elif bin_num.startswith(("51", "52", "53", "54", "55")): brand = "Mastercard"
    elif bin_num.startswith("2"): brand = "Mastercard"
    elif bin_num.startswith(("34", "37")): brand = "American Express"
    elif bin_num.startswith("6"): brand = "Discover"
    elif bin_num.startswith(("2200", "2201", "2202", "2203", "2204")): brand = "Мир"

    valid = luhn_check(card_num)

    try:
        async with session.get(f"https://binlist.net/json/{bin_num}", timeout=10) as r:
            if r.status == 200:
                d = await r.json()
                bank = d.get("bank", {}).get("name", "Неизвестен")
                country = d.get("country", {}).get("name", "Неизвестна")
                scheme = d.get("scheme", brand)
                ctype = d.get("type", "N/A")
                level = d.get("brand", "N/A")
                res = f"💳 BIN: {bin_num}\n"
                res += f"🏦 Банк: {bank}\n"
                res += f"🌍 Страна: {country}\n"
                res += f"💳 Тип: {scheme} ({ctype})\n"
                res += f"⭐ Уровень: {level}\n"
                res += f"✅ Валидность (Luhn): {'Да' if valid else 'Нет'}"
                return res
    except: pass
    return f"💳 BIN: {bin_num}\n🏦 Банк: {brand}\n✅ Валидность: {valid}"

def draw_graph(center, nodes, filename):
    W, H = 800, 800
    img = Image.new("RGB", (W, H), "white")
    draw = ImageDraw.Draw(img)
    try: font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 16)
    except: font = ImageFont.load_default()

    cx, cy = W//2, H//2
    draw.ellipse([cx-30, cy-30, cx+30, cy+30], fill="red")
    draw.text((cx-20, cy-10), center[:10], fill="white", font=font)

    radius = 250
    for i, (name, url) in enumerate(nodes):
        angle = (2 * math.pi * i) / len(nodes)
        x = cx + radius * math.cos(angle)
        y = cy + radius * math.sin(angle)
        draw.line([(cx, cy), (x, y)], fill="gray", width=2)
        draw.ellipse([x-20, y-20, x+20, y+20], fill="lightblue")
        draw.text((x-15, y-8), name[:8], fill="black", font=font)
    img.save(filename)

def analyze_text(text):
    phones = re.findall(r'\+?\d{10,15}', text)
    emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)
    urls = re.findall(r'https?://[^\s]+', text)
    res = []
    if phones: res.append(f"📱 Телефоны: {', '.join(phones)}")
    if emails: res.append(f"📧 Почты: {', '.join(emails)}")
    if urls: res.append(f"🔗 Ссылки:\n" + "\n".join(urls))
    return "\n\n".join(res) if res else "Ничего не найдено."

def generate_pdf(target, data, filename):
    c = canvas.Canvas(filename, pagesize=A4)
    c.setFont(PDF_FONT, 16)
    c.drawString(50, 800, f"OSINT Отчет: {target}")
    c.setFont(PDF_FONT, 10)
    c.drawString(50, 785, f"Дата: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    y = 760
    for line in data.split("\n"):
        if y < 50:
            c.showPage(); c.setFont(PDF_FONT, 10); y = 800
        c.drawString(50, y, line[:100])
        y -= 15
    c.save()

async def get_ip_info(session, ip):
    try:
        async with session.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,as,query,lat,lon", timeout=5) as r:
            d = await r.json()
            if d.get("status") == "success": return d
    except: pass
    return None

async def check_leaks(session, email):
    local_found = []
    if os.path.exists(LEAK_FILE):
        try:
            with open(LEAK_FILE, 'r', encoding='utf-8') as f:
                for line in f:
                    if email in line:
                        local_found.append(line.strip())
                        if len(local_found) >= 5: break
        except: pass
    
    res = ""
    if local_found: res += "📂 Найдено в локальной базе:\n" + "\n".join(local_found) + "\n\n"
    try:
        async with session.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}?truncateResponse=false", headers={"User-Agent": "OSINT-Bot"}, timeout=10) as r:
            if r.status == 200:
                data = await r.json()
                res += "🚨 Публичные утечки:\n" + "\n".join([f"- {b['Name']} ({b.get('BreachDate', 'N/A')})" for b in data[:10]])
            elif r.status == 404:
                res += "✅ В публичных утечках не найден."
    except: pass
    return res if res else "✅ Утечек не найдено."

async def get_whois_info(domain):
    try:
        w = whois.whois(domain)
        if not w.domain_name: return "Домен не найден."
        res = f"🌍 Домен: {w.domain_name}\nРегистратор: {w.registrar}\nСоздан: {w.creation_date}\nИстекает: {w.expiration_date}\nСтрана: {w.country}\n"
        try:
            import dns.resolver
            for rtype in ['A', 'MX', 'TXT']:
                try:
                    ans = dns.resolver.resolve(domain, rtype)
                    res += f"\n{rtype}: " + ", ".join([str(r) for r in ans])
                except: pass
        except: pass
        return res
    except Exception as e:
        return f"Ошибка WHOIS: {e}"

def get_exif_location(img_path):
    try:
        exif = Image.open(img_path)._getexif()
        if not exif: return None
        g = {}
        for tag, value in exif.items():
            if TAGS.get(tag) == 'GPSInfo':
                for t in value: g[GPSTAGS.get(t, t)] = value[t]
        if "GPSLatitude" in g and "GPSLongitude" in g:
            def dec(v): return float(v[0]) + float(v[1])/60 + float(v[2])/3600
            lat, lon = dec(g["GPSLatitude"]), dec(g["GPSLongitude"])
            if g.get("GPSLatitudeRef") == "S": lat = -lat
            if g.get("GPSLongitudeRef") == "W": lon = -lon
            return f"📍 {lat},{lon}\nhttps://maps.google.com/?q={lat},{lon}"
    except: pass
    return None

async def process_photo(session, chat_id, file_id):
    await send(session, chat_id, "📸 Анализирую фото...")
    temp_path = None
    try:
        async with session.get(f"{API}/getFile?file_id={file_id}") as r:
            fp = (await r.json())["result"]["file_path"]
        async with session.get(f"{FILE_API}/{fp}") as r:
            img_data = await r.read()
        
        with tempfile.NamedTemporaryFile(delete=False, suffix=".jpg") as tmp:
            tmp.write(img_data); temp_path = tmp.name

        exif_res = get_exif_location(temp_path)
        try:
            text = pytesseract.image_to_string(Image.open(temp_path), lang="rus+eng").strip()
            ocr_res = f"📝 Текст:\n{text[:500]}" if text else "📝 Текста не найдено."
        except:
            ocr_res = "📝 OCR: Ошибка."

        msg = "📸 Анализ:\n\n"
        if exif_res: msg += exif_res + "\n\n"
        msg += ocr_res
        await send(session, chat_id, msg)
    except Exception as e:
        await send(session, chat_id, f"[-] Ошибка фото: {e}")
    finally:
        if temp_path and os.path.exists(temp_path): os.remove(temp_path)

async def send(session, chat_id, text, reply_markup=None):
    payload = {"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True}
    if reply_markup:
        payload["reply_markup"] = json.dumps(reply_markup) if isinstance(reply_markup, dict) else reply_markup
    for _ in range(3):
        try: await session.post(f"{API}/sendMessage", json=payload, timeout=10); break
        except: await asyncio.sleep(1)

async def send_photo(session, chat_id, filepath):
    try:
        with open(filepath, "rb") as f:
            data = aiohttp.FormData()
            data.add_field("chat_id", str(chat_id)); data.add_field("photo", f)
            await session.post(f"{API}/sendPhoto", data=data, timeout=30)
    except: pass

async def send_document(session, chat_id, filepath):
    try:
        with open(filepath, "rb") as f:
            data = aiohttp.FormData()
            data.add_field("chat_id", str(chat_id)); data.add_field("document", f)
            await session.post(f"{API}/sendDocument", data=data, timeout=30)
    except: pass

async def process_callback(session, callback):
    try:
        chat_id = callback["message"]["chat"]["id"]
        msg_id = callback["message"]["message_id"]
        if callback.get("data") == "check_sub":
            await session.post(f"{API}/answerCallbackQuery", json={"callback_query_id": callback["id"], "text": "✅ Доступ открыт!"})
            await session.post(f"{API}/deleteMessage", json={"chat_id": chat_id, "message_id": msg_id})
            await send(session, chat_id, "Добро пожаловать! Выбери действие:", main_keyboard())
    except Exception as e: print(f"[CB ERR] {e}")

async def handle_inline(session, inline_query):
    query_id = inline_query["id"]
    query = inline_query["query"].strip()
    if not query: return
    found = await check_username(session, query)
    results = []
    if found:
        text = f"🔍 Найдено для {query}:\n" + "\n".join([f"{n}: {u}" for n, u in found])
        results.append({
            "type": "article", "id": "1", "title": f"Результаты по {query}",
            "description": f"Найдено на {len(found)} площадках",
            "input_message_content": {"message_text": text}
        })
    else:
        results.append({
            "type": "article", "id": "1", "title": "Ничего не найдено",
            "description": f"По нику {query} данных нет",
            "input_message_content": {"message_text": f"По нику {query} ничего не найдено."}
        })
    await session.post(f"{API}/answerInlineQuery", json={"inline_query_id": query_id, "results": results, "cache_time": 300})

async def monitor_task(session):
    while True:
        try:
            conn = sqlite3.connect(DB_FILE); c = conn.cursor()
            c.execute("SELECT user_id, keyword FROM monitors")
            rows = c.fetchall(); conn.close()
            for uid, kw in rows:
                res = await search_all(session, f"site:t.me {kw}")
                if "Ничего не найдено." not in res:
                    await send(session, uid, f"📡 Мониторинг '{kw}':\n{res[:1000]}")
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
        try:
            now = time.time()
            to_delete = [uid for uid, ts in last_msg_time.items() if now - ts > 86400]
            for uid in to_delete:
                last_msg_time.pop(uid, None)
                spam_warnings.pop(uid, None)
                user_states.pop(uid, None)
        except: pass

async def process_message(session, msg):
    try:
        chat_id = msg["chat"]["id"]
        user_id = msg["from"]["id"]
        username = msg["from"].get("username", "unknown")
        update_last_seen(user_id, username)

        now = time.time()

        if user_id != ADMIN_ID:
            if user_id in spam_warnings and now < spam_warnings[user_id]:
                return

            if user_id in last_msg_time:
                if now - last_msg_time[user_id] < 1.0:
                    spam_warnings[user_id] = now + 60
                    await send(session, chat_id, "⚠️ Не так быстро. Заблокирован на 1 минуту за спам.")
                    if ADMIN_ID:
                        await send(session, ADMIN_ID, f"🚨 Спам от {username} (ID: `{user_id}`)")
                    return
            last_msg_time[user_id] = now

        if is_banned(user_id):
            await send(session, chat_id, "⛔ Вы забанены.")
            return

        text = msg.get("text", "").strip()

        if user_id == ADMIN_ID:
            if text == "/stats":
                await send(session, chat_id, get_stats()); return
            if text.startswith("/broadcast "):
                b_msg = text.replace("/broadcast ", "")
                users = get_all_users()
                count = 0
                for u in users:
                    try: await session.post(f"{API}/sendMessage", json={"chat_id": u, "text": b_msg}, timeout=5); count += 1
                    except: pass
                await send(session, chat_id, f"✅ Отправлено {count}/{len(users)}"); return
            if text.startswith("/ban "):
                try: set_ban(int(text.split()[1]), True); await send(session, chat_id, "✅ Забанен.")
                except: await send(session, chat_id, "❌ Ошибка.")
                return
            if text.startswith("/unban "):
                try: set_ban(int(text.split()[1]), False); await send(session, chat_id, "✅ Разбанен.")
                except: await send(session, chat_id, "❌ Ошибка.")
                return

        if "photo" in msg: return await process_photo(session, chat_id, msg["photo"][-1]["file_id"])
        
        if not text: return
        state = user_states.get(chat_id)

        if text == "ℹ️ Помощь" or text == "/start":
            user_states[chat_id] = None
            if text == "/start":
                await send(session, chat_id, "Для использования бота подпишись на партнёров ниже:", sub_keyboard())
                return
            await send(session, chat_id, "OSINT BOT v10.3\nВыбери действие на клавиатуре:\n/phone <номер>\n/fio <ФИО>\n/search <запрос>\n/user <ник>\n/ip <адрес>\n/graph <цель>\n/check <текст>\n/pdf <цель>\n/leak <email>\n/whois <домен>\n/json <цель>\n/monitor <слово>\n/transform <ник>\n/shodan <ip>\n/bin <карта>\n/doc <запрос>", main_keyboard())
            return
            
        if text == "👤 Поиск по нику": user_states[chat_id] = "user"; await send(session, chat_id, "Напиши ник (без @):"); return
        if text == "📱 Поиск по номеру": user_states[chat_id] = "phone"; await send(session, chat_id, "Напиши номер телефона:"); return
        if text == "🔍 Поиск в сети": user_states[chat_id] = "search"; await send(session, chat_id, "Что искать в сети?"); return
        if text == "🌐 IP Инфо": user_states[chat_id] = "ip"; await send(session, chat_id, "Введи IP-адрес:"); return
        if text == "🕸 Граф (картинка)": user_states[chat_id] = "graph"; await send(session, chat_id, "Введи цель для графа:"); return
        if text == "🕵️ Анализ текста": user_states[chat_id] = "check"; await send(session, chat_id, "Отправь текст для анализа:"); return
        if text == "📄 PDF Отчет": user_states[chat_id] = "pdf"; await send(session, chat_id, "Введи цель (ник/номер) для PDF-отчета:"); return
        if text == "📧 Утечки": user_states[chat_id] = "leak"; await send(session, chat_id, "Введи email для проверки утечек:"); return
        if text == "🌍 WHOIS": user_states[chat_id] = "whois"; await send(session, chat_id, "Введи домен (например, google.com):"); return
        if text == "💳 Карта (полный)": user_states[chat_id] = "card"; await send(session, chat_id, "Введи полный 16-значный номер карты:"); return
        if text == "📦 JSON Экспорт": user_states[chat_id] = "json"; await send(session, chat_id, "Введи цель для экспорта в JSON:"); return
        if text == "🔗 Трансформация": user_states[chat_id] = "transform"; await send(session, chat_id, "Введи ник для трансформации:"); return
        if text == "🛡 Shodan IP": user_states[chat_id] = "shodan"; await send(session, chat_id, "Введи IP-адрес для проверки через Shodan:"); return
        
        if text == "📝 Документы":
            user_states[chat_id] = None
            await send(session, chat_id, "Выбери тип документа:", doc_keyboard())
            return
            
        if text in ["Поиск по ИНН", "Поиск по СНИЛС", "Поиск по паспорту", "Судебные дела"]:
            dtype = "inn" if "ИНН" in text else "snils" if "СНИЛС" in text else "passport" if "паспорт" in text else "sudy"
            user_states[chat_id] = f"doc_{dtype}"
            await send(session, chat_id, "Введи данные для поиска:")
            return
            
        if text == "⬅️ Назад в меню":
            user_states[chat_id] = None
            await send(session, chat_id, "Главное меню:", main_keyboard())
            return

        if state:
            user_states[chat_id] = None
            if state == "user":
                await send(session, chat_id, "🔎 Ищу по всем площадкам...")
                found = await check_username(session, text)
                await send(session, chat_id, f"👤 {text}\n\n{chr(10).join([f'✅ {n}: {u}' for n, u in found]) if found else 'Ничего не найдено.'}")
            elif state == "phone":
                await send(session, chat_id, "🔍...")
                clean = re.sub(r'\D', '', text)
                query_str = f'"{clean}"'
                res = await search_all(session, query_str, ['vk.com', 'ok.ru', 'avito.ru'])
                await send(session, chat_id, f"📱 {text}\n\n{res}")
            elif state == "search":
                await send(session, chat_id, "🔍...")
                await send(session, chat_id, f"🔗 {text}\n\n{await search_all(session, text)}")
            elif state == "ip":
                await send(session, chat_id, "🌐 Запрос...")
                d = await get_ip_info(session, text)
                if d: await send(session, chat_id, f"🌐 IP: {d.get('query')}\nСтрана: {d.get('country')}\nГород: {d.get('city')}\nISP: {d.get('isp')}")
                else: await send(session, chat_id, "❌ Ошибка.")
            elif state == "graph":
                await send(session, chat_id, "🕸 Строю граф...")
                nodes = await check_username(session, text)
                if nodes:
                    fn = f"graph_{chat_id}.png"
                    draw_graph(text, nodes, fn)
                    await send_photo(session, chat_id, fn)
                    os.remove(fn)
                else: await send(session, chat_id, "Связей не найдено.")
            elif state == "check":
                await send(session, chat_id, f"🕵️ Результат анализа:\n\n{analyze_text(text)}")
            elif state == "pdf":
                await send(session, chat_id, "📄 Собираю данные для PDF...")
                socials = await check_username(session, text)
                graph_rows = get_graph_data(text)
                search = await search_all(session, text)
                report_text = f"Цель: {text}\n\nСоцсети:\n" + "\n".join([f"{n}: {u}" for n, u in socials]) + f"\n\nСвязи:\n{graph_rows}\n\nПоиск:\n{search}"
                fn = f"report_{chat_id}.pdf"
                generate_pdf(text, report_text, fn)
                await send_document(session, chat_id, fn)
                os.remove(fn)
            elif state == "leak":
                await send(session, chat_id, "📧 Проверяю...")
                await send(session, chat_id, f"📧 {text}\n\n{await check_leaks(session, text)}")
            elif state == "whois":
                await send(session, chat_id, "🌍 Запрашиваю WHOIS...")
                await send(session, chat_id, await get_whois_info(text))
            elif state == "card":
                await send(session, chat_id, "💳 Проверяю карту...")
                await send(session, chat_id, await bin_check(session, text))
            elif state == "json":
                await send(session, chat_id, "📦 Собираю JSON...")
                socials = await check_username(session, text)
                data = {
                    "target": text,
                    "socials": [{"name": n, "url": u} for n, u in socials],
                    "graph": get_graph_data(text),
                    "timestamp": datetime.now().isoformat()
                }
                fn = f"data_{chat_id}.json"
                with open(fn, "w", encoding="utf-8") as f: json.dump(data, f, ensure_ascii=False, indent=4)
                await send_document(session, chat_id, fn)
                os.remove(fn)
            elif state.startswith("doc_"):
                dtype = state.replace("doc_", "")
                await send(session, chat_id, "📝 Ищу...")
                res = await search_documents(session, text, dtype)
                await send(session, chat_id, f"📝 {text} ({dtype}):\n\n{res}")
            elif state == "transform":
                await send(session, chat_id, "🔗 Запускаю трансформацию...")
                text_res, found = await transform_chain(session, text)
                await send(session, chat_id, text_res)
                if found:
                    fn = f"graph_{chat_id}.png"
                    draw_graph(text, found, fn)
                    await send_photo(session, chat_id, fn)
                    os.remove(fn)
            elif state == "shodan":
                await send(session, chat_id, "🛡 Запрашиваю Shodan...")
                await send(session, chat_id, await shodan_ip(session, text))
            return

        if not text.startswith("/"): return

        parts = text.split(maxsplit=1)
        cmd, arg = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")

        if cmd == "/user" and arg:
            await send(session, chat_id, "🔎 Ищу...")
            found = await check_username(session, arg)
            await send(session, chat_id, f"👤 {arg}\n\n{chr(10).join([f'✅ {n}: {u}' for n, u in found]) if found else 'Ничего не найдено.'}")
        elif cmd == "/ip" and arg:
            await send(session, chat_id, "🌐 Запрос...")
            d = await get_ip_info(session, arg)
            if d: await send(session, chat_id, f"🌐 IP: {d.get('query')}\nСтрана: {d.get('country')}\nГород: {d.get('city')}\nISP: {d.get('isp')}")
            else: await send(session, chat_id, "❌ Ошибка.")
        elif cmd == "/graph" and arg:
            await send(session, chat_id, "🕸 Строю граф...")
            nodes = await check_username(session, arg)
            if nodes:
                fn = f"graph_{chat_id}.png"
                draw_graph(arg, nodes, fn)
                await send_photo(session, chat_id, fn)
                os.remove(fn)
            else: await send(session, chat_id, "Связей не найдено.")
        elif cmd == "/check" and arg:
            await send(session, chat_id, f"🕵️ Результат анализа:\n\n{analyze_text(arg)}")
        elif cmd == "/search" and arg:
            await send(session, chat_id, "🔍...")
            await send(session, chat_id, f"🔗 {arg}\n\n{await search_all(session, arg)}")
        elif cmd == "/phone" and arg:
            await send(session, chat_id, "🔍...")
            clean = re.sub(r'\D', '', arg)
            query_str = f'"{clean}"'
            res = await search_all(session, query_str, ['vk.com', 'ok.ru', 'avito.ru'])
            await send(session, chat_id, f"📱 {arg}\n\n{res}")
        elif cmd == "/fio" and arg:
            await send(session, chat_id, "🔍...")
            await send(session, chat_id, f"👤 {arg}\n\n{await search_all(session, arg, ['arbitr.ru', 'fssp.gov.ru'])}")
        elif cmd == "/leak" and arg:
            await send(session, chat_id, "📧 Проверяю...")
            await send(session, chat_id, f"📧 {arg}\n\n{await check_leaks(session, arg)}")
        elif cmd == "/whois" and arg:
            await send(session, chat_id, "🌍 Запрашиваю WHOIS...")
            await send(session, chat_id, await get_whois_info(arg))
        elif cmd == "/bin" and arg:
            await send(session, chat_id, "💳 Проверяю карту...")
            await send(session, chat_id, await bin_check(session, arg))
        elif cmd == "/pdf" and arg:
            await send(session, chat_id, "📄 Собираю данные для PDF...")
            socials = await check_username(session, arg)
            graph_rows = get_graph_data(arg)
            search = await search_all(session, arg)
            report_text = f"Цель: {arg}\n\nСоцсети:\n" + "\n".join([f"{n}: {u}" for n, u in socials]) + f"\n\nСвязи:\n{graph_rows}\n\nПоиск:\n{search}"
            fn = f"report_{chat_id}.pdf"
            generate_pdf(arg, report_text, fn)
            await send_document(session, chat_id, fn)
            os.remove(fn)
        elif cmd == "/json" and arg:
            await send(session, chat_id, "📦 Собираю JSON...")
            socials = await check_username(session, arg)
            data = {
                "target": arg,
                "socials": [{"name": n, "url": u} for n, u in socials],
                "graph": get_graph_data(arg),
                "timestamp": datetime.now().isoformat()
            }
            fn = f"data_{chat_id}.json"
            with open(fn, "w", encoding="utf-8") as f: json.dump(data, f, ensure_ascii=False, indent=4)
            await send_document(session, chat_id, fn)
            os.remove(fn)
        elif cmd == "/monitor" and arg:
            try:
                conn = sqlite3.connect(DB_FILE); c = conn.cursor()
                c.execute("INSERT INTO monitors (user_id, keyword) VALUES (?, ?)", (user_id, arg))
                conn.commit(); conn.close()
                await send(session, chat_id, f"📡 Мониторинг '{arg}' включен. Я буду искать это слово в Telegram-каналах каждый час.")
            except: await send(session, chat_id, "❌ Ошибка включения мониторинга.")
        elif cmd == "/transform" and arg:
            await send(session, chat_id, "🔗 Запускаю трансформацию...")
            text_res, found = await transform_chain(session, arg)
            await send(session, chat_id, text_res)
            if found:
                fn = f"graph_{chat_id}.png"
                draw_graph(arg, found, fn)
                await send_photo(session, chat_id, fn)
                os.remove(fn)
        elif cmd == "/shodan" and arg:
            await send(session, chat_id, "🛡 Запрашиваю Shodan...")
            await send(session, chat_id, await shodan_ip(session, arg))
        elif cmd == "/doc" and arg:
            await send(session, chat_id, "📝 Ищу по документам...")
            await send(session, chat_id, f"📝 {arg}\n\n{await search_documents(session, arg, 'general')}")
        elif cmd == "/ping":
            await send(session, chat_id, "🏓 Pong!")
        else:
            await send(session, chat_id, "❌ Неизвестная команда.")
    except Exception as e:
        print(f"[ERR] {e}")
        if ADMIN_ID:
            try: await send(session, ADMIN_ID, f"⚠️ Ошибка: {e}")
            except: pass

async def handle_ping(request): return web.Response(text="alive")

async def start_web_server():
    try:
        app = web.Application()
        app.router.add_get("/", handle_ping)
        runner = web.AppRunner(app)
        await runner.setup()
        port = int(os.environ.get("PORT", 10000))
        site = web.TCPSite(runner, "0.0.0.0", port)
        await site.start()
        print(f"Web server started on port {port}")
    except Exception as e:
        print(f"[WEB ERR] {e}")

async def main():
    init_db()
    if not TOKEN: print("Ошибка: BOT_TOKEN не задан!"); return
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
                        elif "callback_query" in upd: asyncio.create_task(process_callback(session, upd["callback_query"]))
                        elif "inline_query" in upd: asyncio.create_task(handle_inline(session, upd["inline_query"]))
            except Exception as e:
                print(f"Error polling: {e}"); await asyncio.sleep(3)

if __name__ == "__main__":
    asyncio.run(main())
