import asyncio
import aiohttp
import aiosqlite
import html
import ipaddress
import logging
import os
import re
import json
from urllib.parse import quote, unquote
from datetime import datetime
from aiohttp import web

import dns.resolver
import phonenumbers
import whois

BOT_TOKEN = os.getenv("BOT_TOKEN", "")
ADMIN_ID = int(os.getenv("ADMIN_ID", "0"))
DB_PATH = os.getenv("DB_PATH", "/var/data/osint.db")

API = f"https://api.telegram.org/bot{BOT_TOKEN}"
TIMEOUT = 20
MAX_CONCURRENT = 15

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
log = logging.getLogger("SWILL")

session = None
semaphore = asyncio.Semaphore(MAX_CONCURRENT)
user_states = {}
tasks = set()
offset = 0

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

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
    "Spotify": "https://open.spotify.com/user/{}", "Patreon": "https://www.patreon.com/{}",
    "Quora": "https://www.quora.com/profile/{}", "Vimeo": "https://vimeo.com/{}",
    "WeHeartIt": "https://weheartit.com/{}", "Etsy": "https://www.etsy.com/people/{}",
    "Scribd": "https://www.scribd.com/{}", "Slideshare": "https://www.slideshare.net/{}",
    "WordPress": "https://{}.wordpress.com", "Foursquare": "https://foursquare.com/{}",
    "Mastodon": "https://mastodon.social/@{}", "Keybase": "https://keybase.io/{}",
    "HackerNews": "https://news.ycombinator.com/user?id={}", "Roblox": "https://www.roblox.com/user.aspx?username={}",
    "Xbox": "https://xboxgamertag.com/search/{}", "PSN": "https://psnprofiles.com/{}",
}


def esc(v):
    return html.escape(str(v))


def menu():
    return {"keyboard": [
        [{"text": "📧 Email"}, {"text": "📱 Телефон"}],
        [{"text": "🌐 IP"}, {"text": "🔎 Никнейм"}],
        [{"text": "🏷 Домен"}, {"text": "📊 Статистика"}],
        [{"text": "🆔 ФИО / Документы"}, {"text": "💳 Карта (полный)"}],
        [{"text": "📍 Адрес / Квартира"}, {"text": "₿ Крипта"}],
        [{"text": "🕸 Граф связей"}, {"text": "❌ Отмена"}]
    ], "resize_keyboard": True}


def fio_keyboard():
    return {"keyboard": [
        [{"text": "ФИО (суды)"}, {"text": "ИНН"}],
        [{"text": "СНИЛС"}, {"text": "Паспорт"}],
        [{"text": "⬅️ Назад в меню"}]
    ], "resize_keyboard": True}


async def db_init():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute("PRAGMA busy_timeout=5000")
        await db.execute("CREATE TABLE IF NOT EXISTS users (user_id INTEGER PRIMARY KEY, username TEXT, joined_at TEXT DEFAULT CURRENT_TIMESTAMP, last_seen TEXT DEFAULT CURRENT_TIMESTAMP)")
        await db.execute("CREATE TABLE IF NOT EXISTS searches (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, search_type TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
        await db.execute("CREATE TABLE IF NOT EXISTS links (source TEXT, target TEXT, type TEXT)")
        await db.commit()


async def db_register(user_id, username):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("INSERT INTO users(user_id, username) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET username=excluded.username, last_seen=CURRENT_TIMESTAMP", (user_id, username))
        await db.commit()


async def db_log(user_id, t):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("INSERT INTO searches(user_id, search_type) VALUES (?, ?)", (user_id, t))
        await db.commit()


async def db_stats():
    async with aiosqlite.connect(DB_PATH) as db:
        u = await (await db.execute("SELECT COUNT(*) FROM users")).fetchone()
        s = await (await db.execute("SELECT COUNT(*) FROM searches")).fetchone()
    return u[0], s[0]


async def db_add_link(src, tgt, t):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("INSERT INTO links VALUES (?, ?, ?)", (src, tgt, t))
        await db.commit()


async def db_get_links(src):
    async with aiosqlite.connect(DB_PATH) as db:
        rows = await (await db.execute("SELECT target, type FROM links WHERE source=?", (src,))).fetchall()
    return rows


async def api(method, data=None, retries=2):
    for i in range(retries + 1):
        try:
            async with semaphore:
                async with session.post(f"{API}/{method}", json=data or {}, timeout=aiohttp.ClientTimeout(total=TIMEOUT)) as r:
                    res = await r.json(content_type=None)
                    if r.status == 429 and i < retries:
                        await asyncio.sleep(min(res.get("parameters", {}).get("retry_after", 5), 60)); continue
                    if r.status >= 500 and i < retries:
                        await asyncio.sleep(2 ** i); continue
                    if r.status != 200 or not res.get("ok"):
                        return None
                    return res
        except Exception:
            if i < retries: await asyncio.sleep(2 ** i)
    return None


async def send(chat_id, text, keyboard=None):
    text = str(text)
    if len(text) > 4000: text = text[:3950] + "\n\n...сокращено"
    data = {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}
    if keyboard: data["reply_markup"] = keyboard
    return await api("sendMessage", data)


def get_headers():
    return {"User-Agent": UA, "Accept-Language": "ru,en;q=0.9"}


async def safe_get(url, timeout=10):
    try:
        async with session.get(url, headers=get_headers(), timeout=aiohttp.ClientTimeout(total=timeout), allow_redirects=True) as r:
            if r.status == 200: return await r.text()
    except: pass
    return ""


async def email_check(value):
    email = value.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email): return "❌ Некорректный email"
    domain = email.rsplit("@", 1)[1]
    res = [f"📧 <b>Email:</b> <code>{esc(email)}</code>\nДомен: <code>{esc(domain)}</code>"]

    try:
        mx = [str(x.exchange).rstrip(".") for x in await asyncio.to_thread(dns.resolver.resolve, domain, "MX", lifetime=8)]
        res.append(f"MX: {'✅' if mx else '❌'} ({len(mx)})")
    except: res.append("MX: ❌")

    gravatar_url = f"https://www.gravatar.com/avatar/{__import__('hashlib').md5(email.encode()).hexdigest()}?d=404"
    try:
        async with session.get(gravatar_url, timeout=aiohttp.ClientTimeout(total=5)) as r:
            if r.status == 200: res.append("Gravatar: ✅ Найден профиль")
    except: pass

    for site, url_t in [("GitHub", "https://api.github.com/search/users?q={}"), ("Keybase", "https://keybase.io/_/api/1.0/user/lookup.json?email={}")]:
        try:
            async with session.get(url_t.format(quote(email)), headers=get_headers(), timeout=aiohttp.ClientTimeout(total=5)) as r:
                if r.status == 200 and len(await r.text()) > 50: res.append(f"{site}: ✅")
        except: pass

    return "\n".join(res)


async def phone_check(value):
    try:
        n = phonenumbers.parse(value, None)
        if not phonenumbers.is_possible_number(n): return "❌ Неверный формат"
        valid = phonenumbers.is_valid_number(n)
        fmt = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)
        region = phonenumbers.region_code_for_number(n)
        kinds = {0: "Стационарный", 1: "Мобильный", 2: "Смешанный", 3: "Бесплатный", 8: "VoIP"}
        res = [f"📱 <b>Телефон:</b> <code>{esc(fmt)}</code>\nРегион: <code>{esc(region)}</code>\nТип: <code>{kinds.get(phonenumbers.number_type(n), 'Другой')}</code>\nВалидный: {'✅' if valid else '❌'}"]

        try:
            txt = await safe_get(f"https://htmlweb.ru/geo/api.php?json&telcod={re.sub(r'[^0-9]', '', fmt)}")
            if txt:
                d = json.loads(txt)
                if d.get("oper"): res.append(f"Оператор: <code>{esc(d['oper'])}</code>")
                if d.get("region"): res.append(f"Регион: <code>{esc(d['region'])}</code>")
        except: pass

        for site, url_t in [("Avito", "https://www.avito.ru/all?q={}"), ("VK", "https://vk.com/search?c[q]={}&c[section]=people")]:
            try:
                url = url_t.format(quote(fmt))
                async with session.get(url, headers=get_headers(), timeout=aiohttp.ClientTimeout(total=6)) as r:
                    if r.status == 200: res.append(f"{site}: <a href='{url}'>Проверить</a>")
            except: pass

        return "\n".join(res)
    except: return "❌ Формат: +358401234567"


async def ip_check(value):
    try:
        ip = ipaddress.ip_address(value.strip())
        res = [f"🌐 <b>IP:</b> <code>{esc(ip)}</code>"]
        try:
            async with session.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,as,lat,lon,query", timeout=aiohttp.ClientTimeout(total=6)) as r:
                d = await r.json()
                if d.get("status") == "success":
                    res.append(f"Страна: <code>{esc(d.get('country'))}</code>")
                    res.append(f"Город: <code>{esc(d.get('city'))}</code>")
                    res.append(f"ISP: <code>{esc(d.get('isp'))}</code>")
                    res.append(f"AS: <code>{esc(d.get('as'))}</code>")
                    if "lat" in d:
                        res.append(f"Карта: <a href='https://yandex.ru/maps/?pt={d['lon']},{d['lat']}&z=12'>Открыть</a>")
        except: pass
        try:
            async with session.get(f"https://internetdb.shodan.io/{ip}", timeout=aiohttp.ClientTimeout(total=6)) as r:
                if r.status == 200:
                    d = await r.json()
                    if d.get("ports"): res.append(f"Порты: <code>{esc(d['ports'])}</code>")
                    if d.get("vulns"): res.append(f"⚠️ Уязвимости: <code>{esc(d['vulns'])}</code>")
        except: pass
        return "\n".join(res)
    except ValueError: return "❌ Некорректный IP"


async def domain_check(value):
    d = value.strip().lower().rstrip(".")
    try: d = d.encode("idna").decode("ascii")
    except: return "❌ Некорректный домен"
    if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", d): return "❌ Некорректный домен"
    res = [f"🏷 <b>Домен:</b> <code>{esc(d)}</code>"]
    try:
        ips = [str(x) for x in await asyncio.to_thread(dns.resolver.resolve, d, "A", lifetime=8)]
        res.append(f"A: <code>{esc(', '.join(ips))}</code>")
    except: res.append("A: ❌")
    try:
        info = await asyncio.to_thread(whois.whois, d)
        res.append(f"Регистратор: <code>{esc(info.registrar or 'N/A')}</code>")
        created = info.creation_date
        if isinstance(created, list): created = created[0]
        if isinstance(created, datetime): created = created.strftime("%Y-%m-%d")
        res.append(f"Создан: <code>{esc(created or 'N/A')}</code>")
    except: pass
    return "\n".join(res)


async def username_check(value):
    u = value.strip().lstrip("@")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{2,64}", u): return "❌ Некорректный ник"
    found = []
    async def check(name, url_t):
        try:
            url = url_t.format(u)
            async with session.get(url, headers=get_headers(), timeout=aiohttp.ClientTimeout(total=6), allow_redirects=True) as r:
                if r.status == 200 and len(await r.text()) > 100:
                    found.append((name, url)); await db_add_link(u, url, name)
        except: pass
    await asyncio.gather(*[check(k, v) for k, v in SHERLOCK_SITES.items()])
    if not found: return f"🔎 @{esc(u)}: ничего не найдено"
    res = [f"🔎 <b>@{esc(u)}</b> — найдено на {len(found)} площадках:"]
    for n, url in found: res.append(f"✅ <a href='{url}'>{n}</a>")
    return "\n".join(res)


async def fio_check(value):
    q = quote(value)
    res = [f"🆔 <b>ФИО:</b> {esc(value)}", ""]
    res.append(f"⚖️ <a href='https://sudact.ru/search/?q={q}'>Судебные дела (Sudact)</a>")
    res.append(f"⚖️ <a href='https://sudrf.ru/index.php?id=300&fio={q}'>ГАС Правосудие</a>")
    res.append(f"⚖️ <a href='https://kad.arbitr.ru/?query={q}'>Арбитраж</a>")
    res.append(f"💰 <a href='https://fssp.gov.ru/iss/ip?firstname={q}'>ФССП (долги)</a>")
    res.append(f"🏢 <a href='https://egrul.nalog.ru/'>ЕГРЮЛ</a>")
    res.append(f"🏢 <a href='https://www.rusprofile.ru/search?query={q}'>Rusprofile</a>")
    return "\n".join(res)


async def inn_check(value):
    v = re.sub(r"\D", "", value)
    if len(v) not in (10, 12): return "❌ ИНН: 10 или 12 цифр"
    return f"🆔 <b>ИНН:</b> <code>{esc(v)}</code>\n\n<a href='https://egrul.nalog.ru/'>ЕГРЮЛ</a>\n<a href='https://www.rusprofile.ru/search?query={v}'>Rusprofile</a>\n<a href='https://sbis.ru/contragents/{v}'>СБИС</a>"


async def snils_check(value):
    v = re.sub(r"\D", "", value)
    if len(v) != 11: return "❌ СНИЛС: 11 цифр"
    return f"🆔 <b>СНИЛС:</b> <code>{esc(v)}</code>\n\n<a href='https://pfr.gov.ru/'>ПФР</a>"


async def passport_check(value):
    return f"🆔 <b>Паспорт:</b> <code>{esc(value)}</code>\n\n<a href='https://www.gosuslugi.ru/'>Госуслуги</a>\n<a href='https://мвд.рф/'>МВД</a>"


async def card_check(value):
    digits = re.sub(r"\D", "", value)
    if len(digits) < 13: return "❌ Введи полный номер карты"
    bin_num = digits[:6]
    brand = "Unknown"
    if bin_num.startswith("4"): brand = "Visa"
    elif bin_num.startswith(("51","52","53","54","55","2")): brand = "Mastercard"
    elif bin_num.startswith(("34","37")): brand = "Amex"
    elif bin_num.startswith("6"): brand = "Discover"
    elif bin_num.startswith(("2200","2201","2202","2203","2204")): brand = "Мир"

    luhn = False
    try:
        d = [int(x) for x in digits]
        s = sum(d[-1::-2])
        for x in d[-2::-2]:
            x *= 2
            if x > 9: x -= 9
            s += x
        luhn = s % 10 == 0
    except: pass

    res = [f"💳 <b>Карта:</b> BIN <code>{bin_num}</code>", f"Бренд: <code>{brand}</code>", f"Luhn: {'✅' if luhn else '❌'}"]
    try:
        async with session.get(f"https://binlist.net/json/{bin_num}", timeout=aiohttp.ClientTimeout(total=10)) as r:
            if r.status == 200:
                d = await r.json()
                if d.get("bank", {}).get("name"): res.append(f"Банк: <code>{esc(d['bank']['name'])}</code>")
                if d.get("country", {}).get("name"): res.append(f"Страна: <code>{esc(d['country']['name'])}</code>")
                if d.get("type"): res.append(f"Тип: <code>{esc(d['type'])}</code>")
    except: pass
    return "\n".join(res)


async def address_check(value):
    try:
        async with session.get(f"https://nominatim.openstreetmap.org/search?q={quote(value)}&format=json&limit=1", headers={"User-Agent": "OSINT-Bot"}, timeout=aiohttp.ClientTimeout(total=10)) as r:
            if r.status == 200:
                data = await r.json()
                if data:
                    lat, lon = data[0]["lat"], data[0]["lon"]
                    return f"📍 <b>Адрес найден</b>\n\n{esc(data[0]['display_name'])}\n\n<a href='https://yandex.ru/maps/?pt={lon},{lat}&z=18'>Яндекс.Карты</a>\n<a href='https://www.google.com/maps?q={lat},{lon}'>Google Maps</a>"
    except: pass
    return "❌ Адрес не найден"


async def crypto_check(value):
    v = value.strip()
    if re.fullmatch(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$", v):
        return f"₿ <b>BTC:</b> <code>{esc(v)}</code>\n\n<a href='https://www.blockchain.com/btc/address/{v}'>Blockchain.com</a>"
    if re.fullmatch(r"^0x[a-fA-F0-9]{40}$", v):
        return f"Ξ <b>ETH:</b> <code>{esc(v)}</code>\n\n<a href='https://etherscan.io/address/{v}'>Etherscan</a>"
    return "❌ Неизвестный формат (BTC/ETH)"


async def graph_check(value):
    links = await db_get_links(value.strip().lstrip("@"))
    if not links: return "🕸 Связей не найдено"
    res = [f"🕸 <b>Граф:</b> {esc(value)}"]
    for t, typ in links:
        res.append(f"• [{esc(typ)}] <a href='{t}'>link</a>")
    return "\n".join(res)


HANDLERS = {
    "email": email_check, "phone": phone_check, "ip": ip_check,
    "domain": domain_check, "username": username_check, "fio": fio_check,
    "inn": inn_check, "snils": snils_check, "passport": passport_check,
    "card": card_check, "address": address_check, "crypto": crypto_check,
    "graph": graph_check
}

BUTTONS = {
    "📧 Email": "email", "📱 Телефон": "phone", "🌐 IP": "ip",
    "🔎 Никнейм": "username", "🏷 Домен": "domain",
    "🆔 ФИО / Документы": "fio", "💳 Карта (полный)": "card",
    "📍 Адрес / Квартира": "address", "₿ Крипта": "crypto",
    "🕸 Граф связей": "graph"
}


async def process_message(message):
    chat_id = message["chat"]["id"]
    user_id = message.get("from", {}).get("id")
    if not user_id: return
    await db_register(user_id, message["from"].get("username"))
    text = message.get("text", "").strip()
    if not text: return

    if text == "/start":
        user_states.pop(user_id, None)
        await send(chat_id, "⚡ <b>SWILL OSINT MAX</b>\n\nВыбери инструмент:", menu()); return
    if text in ("/cancel", "❌ Отмена"):
        user_states.pop(user_id, None)
        await send(chat_id, "❌ Отменено", menu()); return
    if text == "/stats" or text == "📊 Статистика":
        if text == "/stats" and user_id != ADMIN_ID: return
        u, s = await db_stats()
        await send(chat_id, f"📊 Всего: {u}\nЗапросов: {s}"); return
    if text == "🆔 ФИО / Документы":
        user_states.pop(user_id, None)
        await send(chat_id, "Тип документа:", fio_keyboard()); return
    if text == "⬅️ Назад в меню":
        user_states.pop(user_id, None)
        await send(chat_id, "Меню:", menu()); return
    if text in ["ФИО (суды)", "ИНН", "СНИЛС", "Паспорт"]:
        user_states[user_id] = "fio" if "ФИО" in text else "inn" if "ИНН" in text else "snils" if "СНИЛС" in text else "passport"
        await send(chat_id, "Отправь значение:"); return
    if text in BUTTONS:
        user_states[user_id] = BUTTONS[text]
        await send(chat_id, "Отправь значение:"); return

    state = user_states.get(user_id)
    if state:
        if len(text) > 500: await send(chat_id, "❌ Слишком длинно"); return
        handler = HANDLERS.get(state)
        user_states.pop(user_id, None)
        if not handler: await send(chat_id, "❌ Неизвестно"); return
        await send(chat_id, "⏳ Проверяю...")
        try:
            r = await asyncio.wait_for(handler(text), timeout=30)
            await db_log(user_id, state)
            await send(chat_id, r)
        except asyncio.TimeoutError: await send(chat_id, "⌛ Таймаут")
        except Exception: log.exception("err"); await send(chat_id, "❌ Ошибка")
        return

    await send(chat_id, "Выбери инструмент в меню.", menu())


async def handle_update(update):
    if "message" in update:
        try: await process_message(update["message"])
        except Exception: log.exception("msg")


def task_done(t):
    tasks.discard(t)
    if not t.cancelled() and t.exception(): log.error("task: %s", t.exception())


async def polling():
    global offset
    while True:
        try:
            r = await api("getUpdates", {"offset": offset, "timeout": 30, "allowed_updates": ["message"]}, retries=1)
            if not r: await asyncio.sleep(3); continue
            for u in r.get("result", []):
                offset = max(offset, u["update_id"] + 1)
                if len(tasks) >= 100: continue
                t = asyncio.create_task(handle_update(u))
                tasks.add(t); t.add_done_callback(task_done)
        except asyncio.CancelledError: raise
        except Exception: log.exception("poll"); await asyncio.sleep(5)


async def handle_ping(request): return web.Response(text="alive")


async def start_web_server():
    try:
        app = web.Application()
        app.router.add_get("/", handle_ping)
        runner = web.AppRunner(app); await runner.setup()
        port = int(os.getenv("PORT", "10000"))
        await web.TCPSite(runner, "0.0.0.0", port).start()
        log.info(f"Web on port {port}")
    except Exception as e: log.error(f"Web: {e}")


async def main():
    global session
    if not BOT_TOKEN: raise RuntimeError("BOT_TOKEN required")
    await db_init()
    connector = aiohttp.TCPConnector(limit=MAX_CONCURRENT, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=TIMEOUT)) as client:
        session = client
        await api("deleteWebhook", {"drop_pending_updates": False})
        asyncio.create_task(start_web_server())
        log.info("SWILL OSINT MAX started")
        try: await polling()
        finally:
            for t in list(tasks): t.cancel()
            if tasks: await asyncio.gather(*tasks, return_exceptions=True)


if __name__ == "__main__":
    try: asyncio.run(main())
    except KeyboardInterrupt: pass
