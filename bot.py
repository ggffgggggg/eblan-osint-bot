import os
import re
import socket
import ipaddress
from urllib.parse import urlparse

import requests
import dns.resolver
import phonenumbers
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes

BOT_TOKEN = os.environ["BOT_TOKEN"]
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "change-this-secret")
RENDER_EXTERNAL_HOSTNAME = os.environ.get("RENDER_EXTERNAL_HOSTNAME")
PORT = int(os.environ.get("PORT", "10000"))

HELP = """Доступные команды:
/username имя — ссылка на публичный профиль (без поиска скрытых данных)
/phone номер — проверка формата и региона номера
/email адрес — проверка синтаксиса и MX-записей домена
/ip адрес — базовая информация о публичном IP
/domain домен — DNS-записи домена
/url ссылка — проверка доступности HTTP(S)-ссылки
"""

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "Привет! Я легальный OSINT-бот: проверяю только общедоступные "
        "и технические сведения. Используй /help для списка команд."
    )

async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(HELP)

async def username(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        return await update.message.reply_text("Использование: /username имя")
    name = context.args[0].lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_]{1,30}", name):
        return await update.message.reply_text("Некорректный username.")
    await update.message.reply_text(
        f"Публичная ссылка: https://t.me/{name}\n"
        "Я не устанавливаю личность владельца и не получаю закрытые данные."
    )

async def phone(update: Update, context: ContextTypes.DEFAULT_TYPE):
    raw = " ".join(context.args)
    if not raw:
        return await update.message.reply_text("Использование: /phone +номер")
    try:
        n = phonenumbers.parse(raw, None)
        valid = phonenumbers.is_valid_number(n)
        region = phonenumbers.region_code_for_number(n) or "не определён"
        kind = phonenumbers.number_type(n)
        await update.message.reply_text(
            f"Формат: {'корректный' if valid else 'не подтверждён'}\n"
            f"Страна/регион нумерации: {region}\n"
            f"Тип номера (по плану нумерации): {kind}\n"
            "Владелец и местоположение человека не определяются."
        )
    except Exception:
        await update.message.reply_text("Не удалось разобрать номер. Укажи международный формат, например +...")

async def email(update: Update, context: ContextTypes.DEFAULT_TYPE):
    addr = context.args[0] if context.args else ""
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", addr):
        return await update.message.reply_text("Использование: /email name@example.com")
    domain = addr.rsplit("@", 1)[1]
    try:
        answers = dns.resolver.resolve(domain, "MX")
        mx = sorted(str(x.exchange).rstrip(".") for x in answers)
        result = "MX найдены:\n" + "\n".join(mx)
    except Exception:
        result = "MX-записи не найдены или DNS-запрос не удался."
    await update.message.reply_text(f"Синтаксис адреса выглядит корректно.\n{result}\nВладелец почты не определяется.")

async def ip_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    value = context.args[0] if context.args else ""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return await update.message.reply_text("Использование: /ip публичный_IP")
    if not ip.is_global:
        return await update.message.reply_text("Разрешена проверка только публичных глобальных IP-адресов.")
    try:
        r = requests.get(f"https://ipwho.is/{ip}", timeout=8)
        data = r.json()
        if not data.get("success", True):
            raise ValueError("lookup failed")
        await update.message.reply_text(
            f"IP: {ip}\nСтрана: {data.get('country', '—')}\n"
            f"Регион: {data.get('region', '—')}\nГород: {data.get('city', '—')}\n"
            "Это приблизительная геоинформация IP, не точное местоположение человека."
        )
    except Exception:
        await update.message.reply_text("Не удалось получить общедоступную геоинформацию IP.")

async def domain(update: Update, context: ContextTypes.DEFAULT_TYPE):
    host = context.args[0].strip().lower() if context.args else ""
    host = host.removeprefix("https://").removeprefix("http://").split("/")[0]
    if not host or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", host):
        return await update.message.reply_text("Использование: /domain example.com")
    lines = []
    for record in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            values = [str(x).strip('"') for x in dns.resolver.resolve(host, record)]
            lines.append(f"{record}: " + "; ".join(values[:5]))
        except Exception:
            lines.append(f"{record}: нет данных")
    await update.message.reply_text("\n".join(lines))

async def url_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    value = context.args[0] if context.args else ""
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return await update.message.reply_text("Использование: /url https://example.com")
    try:
        r = requests.get(value, timeout=8, allow_redirects=True, headers={"User-Agent": "PublicOSINTBot/1.0"})
        await update.message.reply_text(
            f"HTTP-код: {r.status_code}\nФинальный адрес: {r.url[:300]}\n"
            f"Тип содержимого: {r.headers.get('content-type', 'не указан')}"
        )
    except Exception:
        await update.message.reply_text("Ссылка недоступна или проверка завершилась по тайм-ауту.")

def main():
    if not RENDER_EXTERNAL_HOSTNAME:
        raise RuntimeError("Не задан RENDER_EXTERNAL_HOSTNAME. Разворачивайте как Render Web Service.")
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("username", username))
    app.add_handler(CommandHandler("phone", phone))
    app.add_handler(CommandHandler("email", email))
    app.add_handler(CommandHandler("ip", ip_cmd))
    app.add_handler(CommandHandler("domain", domain))
    app.add_handler(CommandHandler("url", url_cmd))
    app.run_webhook(
        listen="0.0.0.0",
        port=PORT,
        url_path=WEBHOOK_SECRET,
        webhook_url=f"https://{RENDER_EXTERNAL_HOSTNAME}/{WEBHOOK_SECRET}",
        secret_token=WEBHOOK_SECRET,
        drop_pending_updates=True,
    )

if __name__ == "__main__":
    main()
