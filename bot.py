import asyncio
import aiohttp
import aiosqlite
import html
import ipaddress
import logging
import os
import re
from urllib.parse import quote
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
MAX_CONCURRENT = 10

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
log = logging.getLogger("SWILL")

session = None
semaphore = asyncio.Semaphore(MAX_CONCURRENT)
user_states = {}
tasks = set()
offset = 0


def esc(value):
    return html.escape(str(value))


def menu():
    return {
        "keyboard": [
            [{"text": "📧 Email"}, {"text": "📱 Телефон"}],
            [{"text": "🌐 IP"}, {"text": "🔎 Никнейм"}],
            [{"text": "🏷 Домен"}, {"text": "📊 Статистика"}],
            [{"text": "🆔 ФИО / Документы"}, {"text": "💳 Карта (полный)"}],
            [{"text": "📍 Адрес / Квартира"}, {"text": "❌ Отмена"}]
        ],
        "resize_keyboard": True
    }


def fio_keyboard():
    return {
        "keyboard": [
            [{"text": "ФИО (суды)"}, {"text": "ИНН"}],
            [{"text": "СНИЛС"}, {"text": "Паспорт"}],
            [{"text": "⬅️ Назад в меню"}]
        ],
        "resize_keyboard": True
    }


async def db_init():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute("PRAGMA synchronous=NORMAL")
        await db.execute("PRAGMA busy_timeout=5000")
        await db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY, username TEXT,
                joined_at TEXT DEFAULT CURRENT_TIMESTAMP, last_seen TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS searches (
                id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
                search_type TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        await db.commit()


async def db_register(user_id, username):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            INSERT INTO users(user_id, username) VALUES (?, ?)
            ON CONFLICT(user_id) DO UPDATE SET username=excluded.username, last_seen=CURRENT_TIMESTAMP
        """, (user_id, username))
        await db.commit()


async def db_log(user_id, search_type):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("INSERT INTO searches(user_id, search_type) VALUES (?, ?)", (user_id, search_type))
        await db.commit()


async def db_stats():
    async with aiosqlite.connect(DB_PATH) as db:
        users = await (await db.execute("SELECT COUNT(*) FROM users")).fetchone()
        searches = await (await db.execute("SELECT COUNT(*) FROM searches")).fetchone()
    return users[0], searches[0]


async def api(method, data=None, retries=2):
    for attempt in range(retries + 1):
        try:
            async with semaphore:
                async with session.post(f"{API}/{method}", json=data or {}, timeout=aiohttp.ClientTimeout(total=TIMEOUT)) as response:
                    result = await response.json(content_type=None)
                    if response.status == 429:
                        delay = result.get("parameters", {}).get("retry_after", 5)
                        if attempt < retries:
                            await asyncio.sleep(min(delay, 60))
                            continue
                    if response.status >= 500 and attempt < retries:
                        await asyncio.sleep(2 ** attempt)
                        continue
                    if response.status != 200 or not result.get("ok"):
                        log.warning("Telegram API: %s", result)
                        return None
                    return result
        except (aiohttp.ClientError, asyncio.TimeoutError) as error:
            log.warning("API error: %s", error)
            if attempt < retries:
                await asyncio.sleep(2 ** attempt)
    return None


async def send(chat_id, text, keyboard=None):
    text = str(text)
    if len(text) > 4000:
        text = text[:3950] + "\n\nРезультат сокращён."
    data = {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}
    if keyboard:
        data["reply_markup"] = keyboard
    return await api("sendMessage", data)


def public_search(query):
    q = quote(query, safe="")
    return (
        "🌐 <b>Публичный поиск</b>\n\n"
        f'<a href="https://www.google.com/search?q={q}">Google</a>\n'
        f'<a href="https://www.bing.com/search?q={q}">Bing</a>\n'
        f'<a href="https://duckduckgo.com/?q={q}">DuckDuckGo</a>'
    )


async def email_check(value):
    email = value.strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return "❌ Некорректный email"
    domain = email.rsplit("@", 1)[1]
    try:
        records = await asyncio.to_thread(dns.resolver.resolve, domain, "MX", lifetime=8)
        mx = [str(x.exchange).rstrip(".") for x in records]
    except Exception:
        mx = []
    result = [f"📧 <b>Проверка email</b>\n\nEmail: <code>{esc(email)}</code>\nДомен: <code>{esc(domain)}</code>\nMX-записи: {'найдены' if mx else 'не найдены'}"]
    if mx:
        result.append("\n<b>Почтовые серверы:</b>")
        result.extend(f"• <code>{esc(x)}</code>" for x in mx[:5])
    result.extend(["", public_search(email)])
    return "\n".join(result)


async def phone_check(value):
    try:
        number = phonenumbers.parse(value, None)
        if not phonenumbers.is_possible_number(number):
            return "❌ Неверный формат номера"
        valid = phonenumbers.is_valid_number(number)
        formatted = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
        region = phonenumbers.region_code_for_number(number)
        kind = phonenumbers.number_type(number)
        types_map = {0: "Стационарный", 1: "Мобильный", 2: "Стационарный/Мобильный", 3: "Бесплатный", 8: "VoIP"}
        return (
            "📱 <b>Проверка телефона</b>\n\n"
            f"Номер: <code>{esc(formatted)}</code>\n"
            f"Валидность: {'Да' if valid else 'Нет'}\n"
            f"Регион: <code>{esc(region)}</code>\n"
            f"Код страны: <code>+{number.country_code}</code>\n"
            f"Тип: <code>{types_map.get(kind, 'Другой')}</code>"
        )
    except Exception:
        return "❌ Формат: +358401234567"


async def ip_check(value):
    try:
        ip = ipaddress.ip_address(value.strip())
        if not ip.is_global:
            return "❌ Нужен публичный IP-адрес"
        async with session.get(f"https://internetdb.shodan.io/{ip}", timeout=aiohttp.ClientTimeout(total=TIMEOUT)) as response:
            if response.status == 404:
                return "ℹ️ Информация не найдена"
            if response.status != 200:
                return "❌ Источник временно недоступен"
            data = await response.json()
        ports = data.get("ports", [])
        hostnames = data.get("hostnames", [])
        vulns = data.get("vulns", [])
        return f"🌐 <b>Проверка IP</b>\n\nIP: <code>{esc(ip)}</code>\nПорты: <code>{esc(ports)}</code>\nДомены: <code>{esc(hostnames)}</code>\nУязвимости: <code>{esc(vulns)}</code>"
    except ValueError:
        return "❌ Некорректный IP"
    except Exception:
        return "❌ Ошибка проверки IP"


DOMAIN_RE = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)


async def domain_check(value):
    domain = value.strip().lower().rstrip(".")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return "❌ Некорректный домен"
    if not DOMAIN_RE.fullmatch(domain):
        return "❌ Некорректный домен"
    try:
        records = await asyncio.to_thread(dns.resolver.resolve, domain, "A", lifetime=8)
        ips = [str(x) for x in records]
    except Exception:
        ips = []
    try:
        info = await asyncio.to_thread(whois.whois, domain)
        registrar = info.registrar or "Неизвестно"
        created = info.creation_date or "Неизвестно"
        if isinstance(created, list): created = created[0]
        if isinstance(created, datetime): created = created.strftime("%Y-%m-%d")
    except Exception:
        registrar = "Неизвестно"
        created = "Неизвестно"
    return f"🏷 <b>Проверка домена</b>\n\nДомен: <code>{esc(domain)}</code>\nIP: <code>{esc(ips)}</code>\nРегистратор: <code>{esc(registrar)}</code>\nРегистрация: <code>{esc(created)}</code>"


async def username_check(value):
    username = value.strip().lstrip("@")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{2,64}", username):
        return "❌ Некорректный никнейм"
    return f"🔎 <b>Публичный поиск: {esc(username)}</b>\n\n{public_search(username)}"


async def fio_check(value):
    q = quote(value)
    return (
        f"🆔 <b>Поиск по ФИО: {esc(value)}</b>\n\n"
        f"<b>Судебные дела:</b>\n"
        f'<a href="https://sudact.ru/search/?q={q}">Sudact</a>\n'
        f'<a href="https://sudrf.ru/index.php?id=300&fio={q}">Суды РФ</a>\n'
        f'<a href="https://kad.arbitr.ru/?query={q}">Арбитраж</a>\n\n'
        f"<b>Долги и реестры:</b>\n"
        f'<a href="https://fssp.gov.ru/iss/ip?firstname={q}">ФССП</a>\n'
        f'<a href="https://egrul.nalog.ru/">ЕГРЮЛ</a>'
    )


async def inn_check(value):
    return f"🆔 <b>Поиск по ИНН: {esc(value)}</b>\n\n<a href='https://egrul.nalog.ru/'>Проверить в ЕГРЮЛ</a>\n<a href='https://www.rusprofile.ru/search?query={quote(value)}'>Rusprofile</a>"


async def snils_check(value):
    return f"🆔 <b>Поиск по СНИЛС: {esc(value)}</b>\n\n<a href='https://pfr.gov.ru/'>ПФР</a>"


async def passport_check(value):
    return f"🆔 <b>Поиск по паспорту: {esc(value)}</b>\n\n<a href='https://www.gosuslugi.ru/'>Госуслуги</a>\n<a href='https://мвд.рф/'>МВД</a>"


async def card_check(value):
    digits = re.sub(r'\D', '', value)
    if len(digits) < 16:
        return "❌ Введи полный 16-значный номер"
    bin_num = digits[:6]
    brand = "Неизвестно"
    if bin_num.startswith("4"): brand = "Visa"
    elif bin_num.startswith(("51", "52", "53", "54", "55")): brand = "Mastercard"
    elif bin_num.startswith("2"): brand = "Mastercard"
    elif bin_num.startswith(("34", "37")): brand = "American Express"
    elif bin_num.startswith("6"): brand = "Discover"
    elif bin_num.startswith(("2200", "2201", "2202", "2203", "2204")): brand = "Мир"
    
    luhn = False
    try:
        d = [int(x) for x in digits]
        odd = d[-1::-2]; even = d[-2::-2]
        total = sum(odd)
        for x in even:
            x *= 2
            if x > 9: x -= 9
            total += x
        luhn = total % 10 == 0
    except: pass

    res = f"💳 <b>Проверка карты</b>\n\nBIN: <code>{bin_num}</code>\nБренд: <code>{brand}</code>\nВалидность: <code>{'Да' if luhn else 'Нет'}</code>"
    try:
        async with session.get(f"https://binlist.net/json/{bin_num}", timeout=aiohttp.ClientTimeout(total=10)) as r:
            if r.status == 200:
                d = await r.json()
                bank = d.get("bank", {}).get("name", "Неизвестен")
                country = d.get("country", {}).get("name", "Неизвестна")
                res += f"\nБанк: <code>{esc(bank)}</code>\nСтрана: <code>{esc(country)}</code>"
    except: pass
    return res


async def address_check(value):
    try:
        async with session.get(f"https://nominatim.openstreetmap.org/search?q={quote(value)}&format=json&limit=1", headers={"User-Agent": "OSINT-Bot"}, timeout=aiohttp.ClientTimeout(total=10)) as r:
            if r.status == 200:
                data = await r.json()
                if data:
                    lat = data[0]['lat']; lon = data[0]['lon']; display = data[0]['display_name']
                    return f"📍 <b>Адрес найден</b>\n\n{esc(display)}\n\n<a href='https://yandex.ru/maps/?pt={lon},{lat}&z=18&l=map'>Открыть на Яндекс.Картах</a>"
    except: pass
    return "❌ Адрес не найден"


HANDLERS = {
    "email": email_check, "phone": phone_check, "ip": ip_check,
    "domain": domain_check, "username": username_check, "fio": fio_check,
    "inn": inn_check, "snils": snils_check, "passport": passport_check,
    "card": card_check, "address": address_check
}

BUTTONS = {
    "📧 Email": "email", "📱 Телефон": "phone", "🌐 IP": "ip",
    "🔎 Никнейм": "username", "🏷 Домен": "domain", "🆔 ФИО / Документы": "fio",
    "💳 Карта (полный)": "card", "📍 Адрес / Квартира": "address"
}


async def process_message(message):
    chat_id = message["chat"]["id"]
    user = message.get("from", {})
    user_id = user.get("id")
    if not user_id: return
    await db_register(user_id, user.get("username"))
    text = message.get("text", "").strip()
    if not text: return

    if text == "/start":
        user_states.pop(user_id, None)
        await send(chat_id, "⚡ <b>SWILL OSINT</b>\n\nВыбери инструмент:", menu())
        return

    if text in ("/cancel", "❌ Отмена"):
        user_states.pop(user_id, None)
        await send(chat_id, "❌ Отменено", menu())
        return

    if text == "/stats" or text == "📊 Статистика":
        if text == "/stats" and user_id != ADMIN_ID: return
        users, searches = await db_stats()
        await send(chat_id, f"📊 <b>Статистика</b>\n\nПользователи: <code>{users}</code>\nЗапросы: <code>{searches}</code>")
        return

    if text == "🆔 ФИО / Документы":
        user_states.pop(user_id, None)
        await send(chat_id, "Выбери тип документа:", fio_keyboard())
        return

    if text == "⬅️ Назад в меню":
        user_states.pop(user_id, None)
        await send(chat_id, "Главное меню:", menu())
        return

    if text in ["ФИО (суды)", "ИНН", "СНИЛС", "Паспорт"]:
        user_states[user_id] = "fio" if "ФИО" in text else "inn" if "ИНН" in text else "snils" if "СНИЛС" in text else "passport"
        await send(chat_id, "Отправь значение для поиска:")
        return

    if text in BUTTONS:
        user_states[user_id] = BUTTONS[text]
        await send(chat_id, "Отправь значение для проверки.\nДля отмены нажми «❌ Отмена».")
        return

    state = user_states.get(user_id)
    if state:
        if len(text) > 500:
            await send(chat_id, "❌ Слишком длинный запрос")
            return
        handler = HANDLERS.get(state)
        user_states.pop(user_id, None)
        if not handler:
            await send(chat_id, "❌ Неизвестный инструмент")
            return
        await send(chat_id, "⏳ Выполняю проверку...")
        try:
            result = await asyncio.wait_for(handler(text), timeout=30)
            await db_log(user_id, state)
            await send(chat_id, result)
        except asyncio.TimeoutError:
            await send(chat_id, "⌛ Время проверки истекло")
        except Exception:
            log.exception("Search error")
            await send(chat_id, "❌ Ошибка обработки запроса")
        return

    await send(chat_id, "Выбери инструмент в меню.", menu())


async def handle_update(update):
    message = update.get("message")
    if message:
        try:
            await process_message(message)
        except Exception:
            log.exception("Message processing error")


def task_done(task):
    tasks.discard(task)
    if not task.cancelled():
        error = task.exception()
        if error:
            log.error("Task failed: %s", error)


async def polling():
    global offset
    while True:
        try:
            result = await api("getUpdates", {"offset": offset, "timeout": 30, "allowed_updates": ["message"]}, retries=1)
            if not result:
                await asyncio.sleep(3)
                continue
            for update in result.get("result", []):
                offset = max(offset, update["update_id"] + 1)
                if len(tasks) >= 100:
                    log.warning("Task limit reached")
                    continue
                task = asyncio.create_task(handle_update(update))
                tasks.add(task)
                task.add_done_callback(task_done)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Polling error")
            await asyncio.sleep(5)


async def handle_ping(request):
    return web.Response(text="alive")


async def start_web_server():
    try:
        app = web.Application()
        app.router.add_get("/", handle_ping)
        runner = web.AppRunner(app)
        await runner.setup()
        port = int(os.getenv("PORT", "10000"))
        site = web.TCPSite(runner, "0.0.0.0", port)
        await site.start()
        log.info(f"Web server started on port {port}")
    except Exception as e:
        log.error(f"Web server error: {e}")


async def main():
    global session
    if not BOT_TOKEN:
        raise RuntimeError("BOT_TOKEN is required")
    await db_init()
    connector = aiohttp.TCPConnector(limit=MAX_CONCURRENT, ttl_dns_cache=300)
    timeout = aiohttp.ClientTimeout(total=TIMEOUT)
    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as client:
        session = client
        await api("deleteWebhook", {"drop_pending_updates": False})
        asyncio.create_task(start_web_server())
        log.info("SWILL OSINT started")
        try:
            await polling()
        finally:
            for task in list(tasks):
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            log.info("SWILL OSINT stopped")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
