import asyncio, aiohttp, sqlite3, os, re, json, time, socket, random, tempfile, sys
from urllib.parse import quote, unquote
from datetime import datetime
from PIL import Image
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
ADMIN_ID = int(os.environ.get("ADMIN_ID", "0"))
DB_FILE = "osint_bot.db"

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
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
]

def get_headers():
    return {"User-Agent": random.choice(USER_AGENTS), "Accept-Language": "ru,en;q=0.9"}

def main_keyboard():
    return {"keyboard": [
        [{"text": "👤 Поиск по нику"}, {"text": "📱 Поиск по номеру"}],
        [{"text": "🔍 Поиск в сети"}, {"text": "🌐 IP Инфо"}],
        [{"text": "🕸 Граф связей"}, {"text": "📄 PDF Отчет"}],
        [{"text": "🕵️ Анализ текста"}, {"text": "📧 Утечки"}, {"text": "🌍 WHOIS"}],
        [{"text": "📍 Карта по IP"}, {"text": "ℹ️ Помощь"}]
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
        c.execute('CREATE TABLE IF NOT EXISTS users (user_id INTEGER PRIMARY KEY, last_active REAL, status TEXT DEFAULT "free")')
        c.execute('CREATE TABLE IF NOT EXISTS whitelist (user_id INTEGER PRIMARY KEY)')
        conn.commit(); conn.close()
    except Exception as e: print(f"[DB ERR] {e}")

def is_admin(user_id): return user_id == ADMIN_ID
def is_whitelisted(user_id):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("SELECT 1 FROM whitelist WHERE user_id=?", (user_id,))
        res = c.fetchone(); conn.close()
        return bool(res)
    except: return False

def update_user(user_id):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO users (user_id, last_active) VALUES (?, ?)", (user_id, time.time()))
        conn.commit(); conn.close()
    except: pass

def add_whitelist(user_id):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("INSERT OR IGNORE INTO whitelist (user_id) VALUES (?)", (user_id,))
        conn.commit(); conn.close()
    except: pass

def get_cache(query, max_age=43200):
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

def get_graph(query):
    try:
        conn = sqlite3.connect(DB_FILE); c = conn.cursor()
        c.execute("SELECT target, type FROM links WHERE source=?", (query,))
        rows = c.fetchall(); conn.close()
        return "\n".join([f"[{r[1]}] {r[0]}" for r in rows]) if rows else "Связей не найдено."
    except: return "Ошибка чтения графа."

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
    return list(dict.fromkeys(out))[:15]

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

async def search_all(session, q, sites=None):
    cached = get_cache(f"search:{q}")
    if cached: return cached
    tasks = [fetch_ddg(session, q), fetch_bing(session, q)]
    if sites:
        for s in sites:
            tasks.append(fetch_ddg(session, f"{q} site:{s}")); tasks.append(fetch_bing(session, f"{q} site:{s}"))
    results = await asyncio.gather(*tasks)
    cleaned = clean_links([i for sub in results for i in sub])
    res = "\n".join(cleaned) if cleaned else "Ничего не найдено."
    set_cache(f"search:{q}", res)
    return res

async def check_username(session, username):
    found = []
    async def check_one(name, url_template):
        url = url_template.format(username)
        try:
            async with session.get(url, headers=get_headers(), timeout=5, allow_redirects=True) as r:
                if r.status == 200:
                    found.append(f"✅ {name}: {url}"); add_link(username, url, name)
        except: pass
    await asyncio.gather(*[check_one(k, v) for k, v in SHERLOCK_SITES.items()])
    return "\n".join(sorted(found)) if found else "Ничего не найдено."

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
            if d.get("status") == "success":
                return d
    except: pass
    return None

async def get_ip_map(session, ip):
    try:
        async with session.get(f"http://ip-api.com/json/{ip}?fields=status,lat,lon,city,country", timeout=5) as r:
            d = await r.json()
            if d.get("status") == "success":
                lat, lon = d['lat'], d['lon']
                map_url = f"https://static-maps.yandex.ru/1.x/?ll={lon},{lat}&z=10&l=map&pt={lon},{lat},pm2rdm"
                return f"📍 {d.get('city')}, {d.get('country')}\n{map_url}"
    except: pass
    return "Не удалось получить карту."

async def check_leaks(session, email):
    try:
        async with session.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}?truncateResponse=false", headers={"User-Agent": "OSINT-Bot"}, timeout=10) as r:
            if r.status == 200:
                data = await r.json()
                return "🚨 Найдено в утечках:\n" + "\n".join([f"- {b['Name']} ({b.get('BreachDate', 'N/A')})" for b in data[:10]])
            elif r.status == 404:
                return "✅ Email не найден в публичных утечках."
            else:
                return f"Ошибка API HIBP: {r.status} (возможно, нужен API-ключ)"
    except Exception as e:
        return f"Ошибка проверки: {e}"

async def get_whois(domain):
    try:
        w = whois.whois(domain)
        if not w.domain_name: return "Домен не найден."
        return f"🌍 Домен: {w.domain_name}\nРегистратор: {w.registrar}\nСоздан: {w.creation_date}\nИстекает: {w.expiration_date}\nСтрана: {w.country}"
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
    await send(session, chat_id, "📸 Анализирую фото (OCR + EXIF)...")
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
            ocr_res = "📝 OCR: Ошибка распознавания."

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

async def process_message(session, msg):
    try:
        chat_id = msg["chat"]["id"]
        user_id = msg["from"]["id"]
        update_user(user_id)

        if is_admin(user_id) and msg.get("text", "").startswith("/adduser "):
            try:
                target = int(msg["text"].split()[1])
                add_whitelist(target)
                await send(session, chat_id, f"✅ Пользователь {target} добавлен в белый список.")
            except: await send(session, chat_id, "❌ Ошибка. Используй: /adduser <id>")
            return

        if "photo" in msg: return await process_photo(session, chat_id, msg["photo"][-1]["file_id"])
        
        text = msg.get("text", "").strip()
        if not text: return
        state = user_states.get(chat_id)

        if text == "ℹ️ Помощь" or text == "/start":
            user_states[chat_id] = None
            if text == "/start":
                await send(session, chat_id, "Для использования бота подпишись на партнёров ниже:", sub_keyboard())
                return
            await send(session, chat_id, "OSINT BOT v4\nВыбери действие на клавиатуре:\n/phone <номер>\n/fio <ФИО>\n/search <запрос>\n/user <ник>\n/ip <адрес>\n/graph <цель>\n/check <текст>\n/pdf <цель>\n/leak <email>\n/whois <домен>", main_keyboard())
            return
            
        if text == "👤 Поиск по нику": user_states[chat_id] = "user"; await send(session, chat_id, "Напиши ник (без @):"); return
        if text == "📱 Поиск по номеру": user_states[chat_id] = "phone"; await send(session, chat_id, "Напиши номер телефона:"); return
        if text == "🔍 Поиск в сети": user_states[chat_id] = "search"; await send(session, chat_id, "Что искать в сети?"); return
        if text == "🌐 IP Инфо": user_states[chat_id] = "ip"; await send(session, chat_id, "Введи IP-адрес:"); return
        if text == "🕸 Граф связей": user_states[chat_id] = "graph"; await send(session, chat_id, "Введи цель для графа:"); return
        if text == "🕵️ Анализ текста": user_states[chat_id] = "check"; await send(session, chat_id, "Отправь текст для анализа:"); return
        if text == "📄 PDF Отчет": user_states[chat_id] = "pdf"; await send(session, chat_id, "Введи цель (ник/номер) для PDF-отчета:"); return
        if text == "📧 Утечки": user_states[chat_id] = "leak"; await send(session, chat_id, "Введи email для проверки утечек:"); return
        if text == "🌍 WHOIS": user_states[chat_id] = "whois"; await send(session, chat_id, "Введи домен (например, google.com):"); return
        if text == "📍 Карта по IP": user_states[chat_id] = "map"; await send(session, chat_id, "Введи IP-адрес:"); return

        if state:
            user_states[chat_id] = None
            if state == "user":
                await send(session, chat_id, "🔎 Ищу по всем площадкам (может занять 10-15 сек)...")
                await send(session, chat_id, f"👤 {text}\n\n{await check_username(session, text)}")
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
                if d:
                    await send(session, chat_id, f"🌐 IP: {d.get('query')}\nСтрана: {d.get('country')}\nРегион: {d.get('regionName')}\nГород: {d.get('city')}\nПровайдер: {d.get('isp')}\nAS: {d.get('as')}")
                else:
                    await send(session, chat_id, "❌ Не удалось получить данные.")
            elif state == "graph":
                await send(session, chat_id, f"🕸 Связи для {text}:\n\n{get_graph(text)}")
            elif state == "check":
                await send(session, chat_id, f"🕵️ Результат анализа:\n\n{analyze_text(text)}")
            elif state == "pdf":
                await send(session, chat_id, "📄 Собираю данные для PDF...")
                socials = await check_username(session, text)
                graph = get_graph(text)
                search = await search_all(session, text)
                report_text = f"Цель: {text}\n\nСоцсети:\n{socials}\n\nСвязи:\n{graph}\n\nПоиск:\n{search}"
                fn = f"report_{chat_id}.pdf"
                generate_pdf(text, report_text, fn)
                await send_document(session, chat_id, fn)
                os.remove(fn)
            elif state == "leak":
                await send(session, chat_id, "📧 Проверяю утечки...")
                await send(session, chat_id, f"📧 {text}\n\n{await check_leaks(session, text)}")
            elif state == "whois":
                await send(session, chat_id, "🌍 Запрашиваю WHOIS...")
                await send(session, chat_id, await get_whois(text))
            elif state == "map":
                await send(session, chat_id, "🗺 Создаю карту...")
                await send(session, chat_id, await get_ip_map(session, text))
            return

        if not text.startswith("/"): return

        parts = text.split(maxsplit=1)
        cmd, arg = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")

        if cmd == "/user" and arg:
            await send(session, chat_id, "🔎 Ищу...")
            await send(session, chat_id, f"👤 {arg}\n\n{await check_username(session, arg)}")
        elif cmd == "/ip" and arg:
            await send(session, chat_id, "🌐 Запрос...")
            d = await get_ip_info(session, arg)
            if d:
                await send(session, chat_id, f"🌐 IP: {d.get('query')}\nСтрана: {d.get('country')}\nРегион: {d.get('regionName')}\nГород: {d.get('city')}\nПровайдер: {d.get('isp')}\nAS: {d.get('as')}")
            else:
                await send(session, chat_id, "❌ Не удалось получить данные.")
        elif cmd == "/graph" and arg:
            await send(session, chat_id, f"🕸 Связи для {arg}:\n\n{get_graph(arg)}")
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
            await send(session, chat_id, "📧 Проверяю утечки...")
            await send(session, chat_id, f"📧 {arg}\n\n{await check_leaks(session, arg)}")
        elif cmd == "/whois" and arg:
            await send(session, chat_id, "🌍 Запрашиваю WHOIS...")
            await send(session, chat_id, await get_whois(arg))
        elif cmd == "/pdf" and arg:
            await send(session, chat_id, "📄 Собираю данные для PDF...")
            socials = await check_username(session, arg)
            graph = get_graph(arg)
            search = await search_all(session, arg)
            report_text = f"Цель: {arg}\n\nСоцсети:\n{socials}\n\nСвязи:\n{graph}\n\nПоиск:\n{search}"
            fn = f"report_{chat_id}.pdf"
            generate_pdf(arg, report_text, fn)
            await send_document(session, chat_id, fn)
            os.remove(fn)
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
        runner = web.AppRunner(app); await runner.setup()
        port = int(os.environ.get("PORT", 8080))
        await web.TCPSite(runner, "0.0.0.0", port).start()
    except Exception as e: print(f"[WEB ERR] {e}")

async def main():
    init_db()
    if not TOKEN: print("Ошибка: BOT_TOKEN не задан!"); return
    asyncio.create_task(start_web_server())
    offset = 0
    connector = aiohttp.TCPConnector(resolver=GaiResolver(), family=socket.AF_INET)
    async with aiohttp.ClientSession(connector=connector) as session:
        while True:
            try:
                async with session.get(f"{API}/getUpdates", params={"offset": offset, "timeout": 30}, timeout=35) as r:
                    data = await r.json()
                    for upd in data.get("result", []):
                        offset = upd["update_id"] + 1
                        if "message" in upd: asyncio.create_task(process_message(session, upd["message"]))
                        elif "callback_query" in upd: asyncio.create_task(process_callback(session, upd["callback_query"]))
            except Exception as e:
                print(f"Error polling: {e}"); await asyncio.sleep(3)

if __name__ == "__main__":
    asyncio.run(main())
