import os, re, json, socket, ssl, asyncio, ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
import dns.resolver
import phonenumbers
from phonenumbers import geocoder, carrier, timezone as phone_timezone
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import Application, CommandHandler, MessageHandler, CallbackQueryHandler, ContextTypes, filters

BOT_TOKEN = os.getenv('BOT_TOKEN', '').strip()
WEBHOOK_SECRET = os.getenv('WEBHOOK_SECRET', '').strip()
RENDER_EXTERNAL_URL = os.getenv('RENDER_EXTERNAL_URL', '').strip().rstrip('/')
PORT = int(os.getenv('PORT', '10000'))

if not BOT_TOKEN:
    raise RuntimeError('BOT_TOKEN is missing')
if not re.fullmatch(r'[A-Za-z0-9_-]{1,256}', WEBHOOK_SECRET):
    raise RuntimeError('WEBHOOK_SECRET must contain only A-Z, a-z, 0-9, _ or - (1-256 chars)')

HTTP_HEADERS = {'User-Agent': 'OpenOSINTBot/2.0 (public-source research; contact: admin)'}
USERNAME_SITES = [
    ('GitHub', 'https://github.com/{}'), ('GitLab', 'https://gitlab.com/{}'),
    ('Reddit', 'https://www.reddit.com/user/{}'), ('X', 'https://x.com/{}'),
    ('Instagram', 'https://www.instagram.com/{}/'), ('TikTok', 'https://www.tiktok.com/@{}'),
    ('YouTube', 'https://www.youtube.com/@{}'), ('Twitch', 'https://www.twitch.tv/{}'),
    ('Pinterest', 'https://www.pinterest.com/{}/'), ('Medium', 'https://medium.com/@{}'),
    ('Telegram', 'https://t.me/{}'), ('SoundCloud', 'https://soundcloud.com/{}'),
    ('Behance', 'https://www.behance.net/{}'), ('Dribbble', 'https://dribbble.com/{}'),
    ('CodePen', 'https://codepen.io/{}'), ('Keybase', 'https://keybase.io/{}'),
    ('Mastodon.social', 'https://mastodon.social/@{}'), ('Hugging Face', 'https://huggingface.co/{}'),
]

async def fetch(client, url, method='GET', **kwargs):
    try:
        return await client.request(method, url, follow_redirects=True, timeout=9, **kwargs)
    except Exception:
        return None

def clean_domain(value: str) -> str:
    value = value.strip().lower()
    if '://' in value:
        value = urlparse(value).hostname or ''
    value = value.split('/')[0].split(':')[0].rstrip('.')
    if not re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', value):
        raise ValueError('Укажи корректный домен, например example.com')
    return value

async def username_report(username):
    username = username.strip().lstrip('@')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{2,30}', username):
        raise ValueError('Ник должен содержать 2–30 символов: буквы, цифры, точку, _ или -')
    results = []
    limits = httpx.Limits(max_connections=8)
    async with httpx.AsyncClient(headers=HTTP_HEADERS, limits=limits) as client:
        sem = asyncio.Semaphore(6)
        async def check(name, template):
            async with sem:
                url = template.format(username)
                r = await fetch(client, url, 'GET', headers={'Range': 'bytes=0-2048'})
                if r is None:
                    return name, 'Не удалось проверить', url
                # Avoid treating generic error/anti-bot pages as proof of a profile.
                exists = r.status_code == 200
                if name == 'GitHub' and r.status_code == 404: exists = False
                return name, ('Возможный публичный профиль' if exists else f'Не найдено/недоступно (HTTP {r.status_code})'), url
        results = await asyncio.gather(*(check(n, t) for n,t in USERNAME_SITES))
    found = [(n,s,u) for n,s,u in results if s == 'Возможный публичный профиль']
    lines = [f'🔎 <b>Проверка ника:</b> <code>{username}</code>', f'Проверено площадок: {len(results)}', f'Возможных совпадений: {len(found)}', '', '<b>Возможные профили:</b>']
    if found:
        lines += [f'• {n}: <a href="{u}">открыть</a>' for n,_,u in found]
    else:
        lines.append('Совпадений с HTTP 200 не обнаружено.')
    lines += ['', '⚠️ Это предварительная проверка URL, не подтверждение личности. Некоторые сайты блокируют автоматические запросы или показывают страницы-заглушки.']
    return '\n'.join(lines)

async def domain_report(raw):
    domain = clean_domain(raw)
    resolver = dns.resolver.Resolver(); resolver.lifetime = 4
    records = {}
    for typ in ('A','AAAA','MX','NS','TXT'):
        try:
            ans = await asyncio.to_thread(resolver.resolve, domain, typ)
            records[typ] = [str(x).strip('"') for x in ans][:12]
        except Exception:
            records[typ] = []
    txt = ' '.join(records['TXT'])
    spf = 'есть' if 'v=spf1' in txt else 'не найден'
    dmarc = 'не найден'
    try:
        a = await asyncio.to_thread(resolver.resolve, '_dmarc.'+domain, 'TXT')
        dmarc = '; '.join(str(x).strip('"') for x in a)[:400]
    except Exception: pass
    cert = 'не проверен'
    try:
        def cert_check():
            ctx = ssl.create_default_context()
            with socket.create_connection((domain,443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ss:
                    c = ss.getpeercert()
                    return c.get('notAfter','unknown')
        cert = await asyncio.to_thread(cert_check)
    except Exception as e: cert = 'HTTPS/сертификат недоступен'
    subs = []
    async with httpx.AsyncClient(headers=HTTP_HEADERS, timeout=10) as client:
        r = await fetch(client, f'https://crt.sh/?q=%25.{domain}&output=json')
        if r and r.status_code == 200:
            try:
                seen=set()
                for item in r.json():
                    for host in item.get('name_value','').splitlines():
                        host=host.lower().strip().lstrip('*.')
                        if host.endswith('.'+domain) and host not in seen and len(seen)<25:
                            seen.add(host)
                subs=sorted(seen)
            except Exception: pass
    lines=[f'🌐 <b>Анализ домена:</b> <code>{domain}</code>']
    for typ in ('A','AAAA','MX','NS'):
        lines.append(f'\n<b>{typ}:</b> ' + (', '.join(records[typ]) if records[typ] else 'не найдены'))
    lines += [f'\n<b>SPF:</b> {spf}', f'<b>DMARC:</b> {dmarc}', f'<b>Сертификат TLS:</b> {cert}', '', '<b>Поддомены из Certificate Transparency:</b>']
    lines += [f'• <code>{s}</code>' for s in subs[:20]] if subs else ['Не найдены или источник временно недоступен.']
    lines += ['', '<a href="https://rdap.org/domain/'+domain+'">Открыть RDAP/регистрационные данные</a>', '⚠️ DNS/CT-данные могут быть неполными и не доказывают принадлежность домена конкретному человеку.']
    return '\n'.join(lines)

async def email_report(raw):
    email = raw.strip().lower()
    if len(email)>254 or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", email):
        raise ValueError('Укажи корректный email в формате name@example.com')
    domain = email.rsplit('@',1)[1]
    resolver=dns.resolver.Resolver(); resolver.lifetime=4
    try:
        mx=await asyncio.to_thread(resolver.resolve,domain,'MX')
        mxs=sorted([f'{x.preference} {x.exchange}' for x in mx])
    except Exception: mxs=[]
    try:
        txt=await asyncio.to_thread(resolver.resolve,domain,'TXT')
        spf=any('v=spf1' in str(x).lower() for x in txt)
    except Exception: spf=False
    try:
        dm=await asyncio.to_thread(resolver.resolve,'_dmarc.'+domain,'TXT')
        dmarc='; '.join(str(x).strip('"') for x in dm)
    except Exception: dmarc='не найден'
    return (f'✉️ <b>Email — техническая проверка</b>\nАдрес: <code>{email}</code>\nДомен: <code>{domain}</code>\n'
            f'MX: {", ".join(mxs) if mxs else "не найдены"}\nSPF: {"найден" if spf else "не найден"}\nDMARC: {dmarc}\n\n'
            '⚠️ Проверка не подтверждает существование почтового ящика или личность владельца. Содержимое писем и закрытые базы не проверяются.')

def phone_report(raw):
    try:
        num=phonenumbers.parse(raw.strip(), None)
    except Exception:
        raise ValueError('Введи номер с кодом страны, например +4915112345678')
    if not phonenumbers.is_possible_number(num): raise ValueError('Номер не похож на корректный. Добавь международный код, например +49.')
    valid=phonenumbers.is_valid_number(num)
    region=geocoder.description_for_number(num,'ru') or 'не определён'
    oper=carrier.name_for_number(num,'ru') or 'не определён по доступным метаданным'
    zones=', '.join(phone_timezone.time_zones_for_number(num)) or 'не определён'
    return (f'📱 <b>Технический анализ номера</b>\nФормат: <code>{phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)}</code>\n'
            f'Возможный регион нумерации: {region}\nОператор из справочных метаданных: {oper}\nЧасовой пояс: {zones}\n'
            f'Формат валиден по плану нумерации: {"да" if valid else "нет"}\n\n'
            '⚠️ Это не поиск владельца. Перенос номера между операторами и виртуальные номера могут делать сведения об операторе неточными.')

async def ip_report(raw):
    try: ip=ipaddress.ip_address(raw.strip())
    except ValueError: raise ValueError('Укажи корректный IPv4 или IPv6 адрес.')
    if not ip.is_global: raise ValueError('Можно анализировать только публичный IP. Частные и локальные адреса не обрабатываются.')
    async with httpx.AsyncClient(headers=HTTP_HEADERS, timeout=8) as client:
        r=await fetch(client, f'https://ipwho.is/{ip}')
    if not r or r.status_code!=200: raise ValueError('Источник геоданных временно недоступен.')
    d=r.json()
    if not d.get('success',True): raise ValueError('Источник не вернул данные по этому IP.')
    conn=d.get('connection') or {}
    return (f'🛰️ <b>Публичный IP:</b> <code>{ip}</code>\nСтрана: {d.get("country") or "—"}\nРегион/город: {d.get("region") or "—"} / {d.get("city") or "—"}\n'
            f'Провайдер/организация: {conn.get("isp") or "—"}\nASN: {conn.get("asn") or "—"}\nТип: {conn.get("type") or "—"}\n'
            f'Координаты приблизительные: {d.get("latitude","—")}, {d.get("longitude","—")}\n\n'
            '⚠️ Геолокация IP приблизительная и обычно указывает на сеть/узел провайдера, а не точный адрес человека.')

HELP = ('<b>OSINT PRO — меню</b>\n\nОтправь команду с данными:\n'
        '<code>/user nickname</code> — публичные профили по нику\n'
        '<code>/email name@example.com</code> — MX/SPF/DMARC\n'
        '<code>/phone +4915112345678</code> — метаданные номера\n'
        '<code>/ip 8.8.8.8</code> — публичный IP\n'
        '<code>/domain example.com</code> — DNS, TLS, публичные поддомены\n\n'
        'Можно также просто отправить данные, а затем выбрать тип проверки кнопкой.\n\n'
        'Работаем только с публичными источниками и техническими метаданными.')

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    kb=[[InlineKeyboardButton('🔎 Ник',callback_data='user'),InlineKeyboardButton('✉️ Email',callback_data='email')],
        [InlineKeyboardButton('📱 Телефон',callback_data='phone'),InlineKeyboardButton('🛰️ IP',callback_data='ip')],
        [InlineKeyboardButton('🌐 Домен',callback_data='domain')]]
    await update.message.reply_text('🛡️ <b>OSINT PRO запущен</b>\nВыбери тип анализа или отправь /help.',parse_mode='HTML',reply_markup=InlineKeyboardMarkup(kb))

async def help_cmd(update, context): await update.message.reply_text(HELP,parse_mode='HTML',disable_web_page_preview=True)

async def run_check(update, context, kind, value):
    msg=await update.effective_message.reply_text('⏳ Проверяю публичные источники…')
    try:
        funcs={'user':username_report,'email':email_report,'phone':phone_report,'ip':ip_report,'domain':domain_report}
        result=await funcs[kind](value)
        await msg.edit_text(result,parse_mode='HTML',disable_web_page_preview=True)
    except ValueError as e: await msg.edit_text('⚠️ '+str(e))
    except Exception: await msg.edit_text('Не удалось выполнить проверку. Попробуй позже или проверь формат данных.')

async def cmd_factory(update, context, kind):
    value=' '.join(context.args).strip()
    if not value:
        await update.message.reply_text('Укажи значение после команды. Например: /'+kind+' '+({'user':'nickname','email':'name@example.com','phone':'+4915112345678','ip':'8.8.8.8','domain':'example.com'}[kind]))
        return
    await run_check(update,context,kind,value)

async def cmd_user(u,c): await cmd_factory(u,c,'user')
async def cmd_email(u,c): await cmd_factory(u,c,'email')
async def cmd_phone(u,c): await cmd_factory(u,c,'phone')
async def cmd_ip(u,c): await cmd_factory(u,c,'ip')
async def cmd_domain(u,c): await cmd_factory(u,c,'domain')

async def choose(update, context):
    q=update.callback_query; await q.answer()
    kind=q.data
    context.user_data['pending_kind']=kind
    prompts={'user':'Отправь ник без @.','email':'Отправь email.','phone':'Отправь номер с кодом страны, например +49…','ip':'Отправь публичный IP.','domain':'Отправь домен, например example.com.'}
    await q.message.reply_text(prompts[kind])

async def text_handler(update, context):
    value=update.message.text.strip()
    kind=context.user_data.pop('pending_kind',None)
    if kind:
        await run_check(update,context,kind,value); return
    kb=[[InlineKeyboardButton('Ник',callback_data='user'),InlineKeyboardButton('Email',callback_data='email')],
        [InlineKeyboardButton('Телефон',callback_data='phone'),InlineKeyboardButton('IP',callback_data='ip')],
        [InlineKeyboardButton('Домен',callback_data='domain')]]
    await update.message.reply_text('Что проверяем?',reply_markup=InlineKeyboardMarkup(kb))

async def error_handler(update, context):
    # Do not log user-submitted values or secrets.
    print('Update processing error:', type(context.error).__name__)

def main():
    app=Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler('start',start)); app.add_handler(CommandHandler('help',help_cmd))
    app.add_handler(CommandHandler('user',cmd_user)); app.add_handler(CommandHandler('email',cmd_email))
    app.add_handler(CommandHandler('phone',cmd_phone)); app.add_handler(CommandHandler('ip',cmd_ip)); app.add_handler(CommandHandler('domain',cmd_domain))
    app.add_handler(CallbackQueryHandler(choose)); app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND,text_handler))
    app.add_error_handler(error_handler)
    app.run_webhook(listen='0.0.0.0',port=PORT,url_path=BOT_TOKEN.split(':',1)[0],webhook_url=f'{RENDER_EXTERNAL_URL}/{BOT_TOKEN.split(":",1)[0]}',secret_token=WEBHOOK_SECRET,drop_pending_updates=True)

if __name__=='__main__': main()
