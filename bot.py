import asyncio, aiohttp, sqlite3, os, re, json, time, socket, random, tempfile, sys
from urllib.parse import quote, unquote
from datetime import datetime
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
from aiohttp import web
import pytesseract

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

user_states = {}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
]

def get_headers():
    return {"User-Agent": random.choice(USER_AGENTS), "Accept-Language": "ru,en;q=0.9"}

def main_keyboard():
    return {
        "keyboard": [
            [{"text": "👤 Поиск по нику"}, {"text": "📱 Поиск по номеру"}],
            [{"text": "🔍 Поиск в сети"}, {"text": "🌐 IP Инфо"}],
            [{"text": "🕸 Граф связей"}, {"text": "ℹ️ Помощь"}]
        ],
        "resize_keyboard": True,
        "is_persistent": True
    }

def sub_keyboard():
    kb = []
    for link in PARTNER_LINKS:
        kb.append([{"text": link["name"], "url": link["url"]}])
    kb.append([{"text": "✅ Я подписался", "callback_data": "check_sub"}])
    return {"inline_keyboard": kb}

def init_db():
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute('CREATE TABLE IF NOT EXISTS cache (query TEXT PRIMARY KEY, result TEXT, timestamp REAL)')
        c.execute('CREATE TABLE IF NOT EXISTS links (source TEXT, target TEXT, type TEXT, timestamp REAL)')
        conn.commit(); conn.close()
    except Exception as e:
        print(f"[DB ERR] {e}")

def get_cache(query, max_age=43200):
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("SELECT result, timestamp FROM cache WHERE query=?", (query,))
        row = c.fetchone(); conn.close()
        return row[0] if row and (time.time() - row[1] < max_age) else None
    except:
        return None

def set_cache(query, result):
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("INSERT OR REPLACE INTO cache (query, result, timestamp) VALUES (?, ?, ?)", (query, result, time.time()))
        conn.commit(); conn.close()
    except:
        pass

def add_link(source, target, link_type):
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("INSERT INTO links (source, target, type, timestamp) VALUES (?, ?, ?, ?)", (source, target, link_type, time.time()))
        conn.commit(); conn.close()
    except:
        pass

def get_graph(query):
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("SELECT target, type FROM links WHERE source=?", (query,))
        rows = c.fetchall(); conn.close()
        return "\n".join([f"[{r[1]}] {r[0]}" for r in rows]) if rows else "Связей не найдено."
    except:
        return "Ошибка чтения графа."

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
    platforms = {"GitHub": "https://github.com/{}", "VK": "https://vk.com/{}", "Instagram": "https://www.instagram.com/{}/", "TikTok": "https://www.tiktok.com/@{}", "Telegram": "https://t.me/{}"}
    found = []
    async def check_one(name, url_template):
        url = url_template.format(username)
        try:
            async with session.get(url, headers=get_headers(), timeout=5, allow_redirects=True) as r:
                if r.status == 200:
                    found.append(f"✅ {name}: {url}"); add_link(username, url, name)
        except: pass
    await asyncio.gather(*[check_one(k, v) for k, v in platforms.items()])
    return "\n".join(sorted(found)) if found else "Ничего не найдено."

async def get_ip_info(session, ip):
    try:
        async with session.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,as,query", timeout=5) as r:
            d = await r.json()
            if d.get("status") == "success":
                return f"🌐 IP: {d.get('query')}\nСтрана: {d.get('country')}\nРегион: {d.get('regionName')}\nГород: {d.get('city')}\nПровайдер: {d.get('isp')}\nAS: {d.get('as')}"
    except: pass
    return "Не удалось получить данные."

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

async def process_callback(session, callback):
    try:
        chat_id = callback["message"]["chat"]["id"]
        msg_id = callback["message"]["message_id"]
        data = callback.get("data")

        if data == "check_sub":
            await session.post(f"{API}/answerCallbackQuery", json={"callback_query_id": callback["id"], "text": "✅ Доступ открыт!", "show_alert": False})
            await session.post(f"{API}/deleteMessage", json={"chat_id": chat_id, "message_id": msg_id})
            await send(session, chat_id, "Добро пожаловать! Выбери действие:", main_keyboard())
    except Exception as e:
        print(f"[CB ERR] {e}")

async def process_message(session, msg):
    try:
        chat_id = msg["chat"]["id"]
        
        if "photo" in msg: return await process_photo(session, chat_id, msg["photo"][-1]["file_id"])
        
        text = msg.get("text", "").strip()
        if not text: return
        
        state = user_states.get(chat_id)

        if text == "ℹ️ Помощь" or text == "/start":
            user_states[chat_id] = None
            if text == "/start":
                await send(session, chat_id, "Для использования бота подпишись на партнёров ниже:", sub_keyboard())
                return
            kb = main_keyboard()
            await send(session, chat_id, "OSINT BOT v2\nВыбери действие на клавиатуре или используй команды:\n/phone <номер>\n/fio <ФИО>\n/search <запрос>\n/user <ник>\n/ip <адрес>\n/graph <цель>\n\nМожно отправить фото (EXIF + OCR).", kb)
            return
            
        if text == "👤 Поиск по нику":
            user_states[chat_id] = "user"
            await send(session, chat_id, "Напиши ник (без @):")
            return
        if text == "📱 Поиск по номеру":
            user_states[chat_id] = "phone"
            await send(session, chat_id, "Напиши номер телефона:")
            return
        if text == "🔍 Поиск в сети":
            user_states[chat_id] = "search"
            await send(session, chat_id, "Что искать в сети?")
            return
        if text == "🌐 IP Инфо":
            user_states[chat_id] = "ip"
            await send(session, chat_id, "Введи IP-адрес:")
            return
        if text == "🕸 Граф связей":
            user_states[chat_id] = "graph"
            await send(session, chat_id, "Введи цель (ник/номер) для поиска связей:")
            return

        if state:
            user_states[chat_id] = None
            if state == "user":
                await send(session, chat_id, "🔎 Ищу ник...")
                await send(session, chat_id, f"👤 {text}\n\n{await check_username(session, text)}")
            elif state == "phone":
                await send(session, chat_id, "🔍...")
                clean = re.sub(r'\D', '', text)
                res = await search_all(session, f'"{clean}"', ["vk.com", "ok.ru", "avito.ru"])
                await send(session, chat_id, f"📱 {text}\n\n{res}")
            elif state == "search":
                await send(session, chat_id, "🔍...")
                await send(session, chat_id, f"🔗 {text}\n\n{await search_all(session, text)}")
            elif state == "ip":
                await send(session, chat_id, "🌐 Запрос...")
                await send(session, chat_id, await get_ip_info(session, text))
            elif state == "graph":
                await send(session, chat_id, f"🕸 Связи для {text}:\n\n{get_graph(text)}")
            return

        if not text.startswith("/"): 
            return

        parts = text.split(maxsplit=1)
        cmd, arg = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")

        if cmd == "/user" and arg:
            await send(session, chat_id, "🔎 Ищу ник...")
            await send(session, chat_id, f"👤 {arg}\n\n{await check_username(session, arg)}")
        elif cmd == "/ip" and arg:
            await send(session, chat_id, "🌐 Запрос...")
            await send(session, chat_id, await get_ip_info(session, arg))
        elif cmd == "/graph" and arg:
            await send(session, chat_id, f"🕸 Связи для {arg}:\n\n{get_graph(arg)}")
        elif cmd == "/search" and arg:
            await send(session, chat_id, "🔍...")
            await send(session, chat_id, f"🔗 {arg}\n\n{await search_all(session, arg)}")
        elif cmd == "/phone" and arg:
            await send(session, chat_id, "🔍...")
            clean = re.sub(r'\D', '', arg)
            res = await search_all(session, f'"{clean}"', ["vk.com", "ok.ru", "avito.ru"])
            await send(session, chat_id, f"📱 {arg}\n\n{res}")
        elif cmd == "/fio" and arg:
            await send(session, chat_id, "🔍...")
            res = await search_all(session, arg, ["arbitr.ru", "fssp.gov.ru"])
            await send(session, chat_id, f"👤 {arg}\n\n{res}")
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
    except Exception as e:
        print(f"[WEB ERR] {e}")

async def main():
    init_db()
    if not TOKEN:
        print("Ошибка: BOT_TOKEN не задан!"); return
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
