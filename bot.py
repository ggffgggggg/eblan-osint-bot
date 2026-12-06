import os, re, json, html, socket, ipaddress, asyncio, sqlite3, hashlib, logging, io, ssl
from datetime import datetime, timezone
from urllib.parse import urlparse, quote
import aiohttp
import dns.asyncresolver
import phonenumbers
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.constants import ParseMode
from telegram.ext import Application, CommandHandler, CallbackQueryHandler, ContextTypes

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("osint-ultimate-max")

TOKEN = os.getenv("BOT_TOKEN", "").strip()
PORT = int(os.getenv("PORT", "10000"))
WEBHOOK_URL = (os.getenv("WEBHOOK_URL", "").strip() or os.getenv("RENDER_EXTERNAL_URL", "").strip())
WEBHOOK_PATH = os.getenv("WEBHOOK_PATH", "tg-hook").strip().strip("/")
WEBHOOK_SECRET = os.getenv("TELEGRAM_WEBHOOK_TOKEN", "").strip()
DB_PATH = os.getenv("DB_PATH", "/tmp/osint_ultimate.sqlite3")
BRAVE_API_KEY = os.getenv("BRAVE_SEARCH_API_KEY", "").strip()
TIMEOUT = aiohttp.ClientTimeout(total=15, connect=6)
LIMIT = asyncio.Semaphore(10)

PLATFORMS = [
("GitHub","https://github.com/{u}"),("GitLab","https://gitlab.com/{u}"),("Codeberg","https://codeberg.org/{u}"),
("Reddit","https://www.reddit.com/user/{u}/"),("Pinterest","https://www.pinterest.com/{u}/"),
("Medium","https://medium.com/@{u}"),("Dev.to","https://dev.to/{u}"),("Replit","https://replit.com/@{u}"),
("Hacker News","https://news.ycombinator.com/user?id={u}"),("Keybase","https://keybase.io/{u}"),
("Twitch","https://www.twitch.tv/{u}"),("YouTube","https://www.youtube.com/@{u}"),
("TikTok","https://www.tiktok.com/@{u}"),("Instagram","https://www.instagram.com/{u}/"),
("X","https://x.com/{u}"),("Facebook","https://www.facebook.com/{u}"),
("Telegram","https://t.me/{u}"),("SoundCloud","https://soundcloud.com/{u}"),
("Vimeo","https://vimeo.com/{u}"),("Behance","https://www.behance.net/{u}"),
("Dribbble","https://dribbble.com/{u}"),("Gravatar","https://gravatar.com/{u}"),
("Flickr","https://www.flickr.com/people/{u}/"),("Patreon","https://www.patreon.com/{u}"),
("Ko-fi","https://ko-fi.com/{u}"),("WordPress","https://{u}.wordpress.com"),
("Kaggle","https://www.kaggle.com/{u}"),("Hugging Face","https://huggingface.co/{u}"),
("npm","https://www.npmjs.com/~{u}"),("PyPI","https://pypi.org/user/{u}/"),
("Docker Hub","https://hub.docker.com/u/{u}"),("Steam","https://steamcommunity.com/id/{u}"),
("Chess.com","https://www.chess.com/member/{u}"),("Letterboxd","https://letterboxd.com/{u}/"),
("Last.fm","https://www.last.fm/user/{u}"),("Wattpad","https://www.wattpad.com/user/{u}"),
("Product Hunt","https://www.producthunt.com/@{u}"),("Bluesky","https://bsky.app/profile/{u}.bsky.social"),
("Threads","https://www.threads.net/@{u}"),("Mixcloud","https://www.mixcloud.com/{u}/"),
("Giphy","https://giphy.com/{u}"),("Instructables","https://www.instructables.com/member/{u}/")
]

def esc(v): return html.escape(str(v), quote=True)
def db():
    c=sqlite3.connect(DB_PATH)
    c.execute("""CREATE TABLE IF NOT EXISTS scans(
      id INTEGER PRIMARY KEY AUTOINCREMENT, uid INTEGER, kind TEXT, qhash TEXT,
      created TEXT, result TEXT)""")
    c.commit()
    return c
def save(uid, kind, query, result):
    try:
        c=db()
        c.execute("INSERT INTO scans(uid,kind,qhash,created,result) VALUES(?,?,?,?,?)",
          (uid,kind,hashlib.sha256(query.encode()).hexdigest()[:16],
           datetime.now(timezone.utc).isoformat(),json.dumps(result,ensure_ascii=False)[:60000]))
        c.commit(); c.close()
    except Exception: log.exception("history save failed")
def menu():
    return InlineKeyboardMarkup([
      [InlineKeyboardButton("👤 Username",callback_data="h_username"),InlineKeyboardButton("📱 Телефон",callback_data="h_phone")],
      [InlineKeyboardButton("✉️ Email",callback_data="h_email"),InlineKeyboardButton("🌐 IP",callback_data="h_ip")],
      [InlineKeyboardButton("🧭 Домен",callback_data="h_domain"),InlineKeyboardButton("🔗 URL",callback_data="h_url")],
      [InlineKeyboardButton("🔎 Публичный поиск",callback_data="h_search"),InlineKeyboardButton("🗂 История",callback_data="history")],
      [InlineKeyboardButton("📄 Отчёт",callback_data="report")]
    ])
HELP={
"h_username":"Команда: /username ник — публичные профильные URL-кандидаты и опциональный публичный поиск.",
"h_phone":"Команда: /phone +48123456789 — формат, регион и тип номера; не поиск владельца.",
"h_email":"Команда: /email name@example.com — MX, SPF, DMARC и DNS домена.",
"h_ip":"Команда: /ip 8.8.8.8 — публичные IP-данные, ASN/ISP, PTR и приблизительная геолокация.",
"h_domain":"Команда: /domain example.com — DNS, RDAP, сертификаты и публичные поддомены.",
"h_url":"Команда: /url https://example.com — безопасная проверка публичного HTTP(S) ресурса.",
"h_search":"Команда: /search запрос — публичные результаты Brave Search. Нужен BRAVE_SEARCH_API_KEY в Render."
}
async def session():
    return aiohttp.ClientSession(timeout=TIMEOUT,headers={"User-Agent":"OSINT-Ultimate-Max/1.0"})
async def request_json(url, headers=None):
    async with LIMIT:
        async with aiohttp.ClientSession(timeout=TIMEOUT,headers=headers or {"User-Agent":"OSINT-Ultimate-Max/1.0"}) as s:
            async with s.get(url,allow_redirects=True) as r:
                if r.status != 200: return None
                return await r.json(content_type=None)
async def dns_query(name, typ):
    try:
        ans=await dns.asyncresolver.resolve(name,typ,lifetime=5)
        return [str(x) for x in ans]
    except Exception: return []
async def public_ips(host):
    try:
        infos=await asyncio.get_running_loop().getaddrinfo(host,None,type=socket.SOCK_STREAM)
        ips=sorted({x[4][0] for x in infos})
        if not ips or any(not ipaddress.ip_address(x).is_global for x in ips):
            raise ValueError("Адрес локальный, приватный или зарезервированный")
        return ips
    except Exception as e: raise ValueError(f"DNS/защита URL: {e}")
async def web_probe(url):
    p=urlparse(url)
    if p.scheme not in ("http","https") or not p.hostname: raise ValueError("Нужен корректный HTTP(S) URL")
    ips=await public_ips(p.hostname)
    # Disable redirects: prevents redirect-based SSRF to private services.
    async with LIMIT:
      async with aiohttp.ClientSession(timeout=TIMEOUT,headers={"User-Agent":"OSINT-Ultimate-Max/1.0"}) as s:
       async with s.get(url,allow_redirects=False,ssl=True) as r:
        body=await r.content.read(160000)
        return {"status":r.status,"headers":dict(r.headers),"body":body.decode("utf-8","replace"),
                "ips":ips,"final_url":str(r.url)}
async def brave_search(q, count=8):
    if not BRAVE_API_KEY: return None
    headers={"Accept":"application/json","X-Subscription-Token":BRAVE_API_KEY}
    url="https://api.search.brave.com/res/v1/web/search?q="+quote(q)+"&count="+str(count)
    return await request_json(url,headers)

async def username_cmd(update, context):
    if not context.args: return await update.message.reply_text("Использование: /username ник")
    u=" ".join(context.args).strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,30}",u):
        return await update.message.reply_text("Допустимы 2–30 символов: латиница, цифры, точка, _ и -.")
    async with await session() as s:
      async def probe(name,tmpl):
        url=tmpl.format(u=quote(u,safe="._-"))
        try:
          async with LIMIT:
           async with s.get(url,allow_redirects=False) as r: return {"site":name,"url":url,"status":r.status}
        except Exception: return {"site":name,"url":url,"status":None}
      results=await asyncio.gather(*(probe(n,t) for n,t in PLATFORMS))
    lines=[f"👤 <b>Username: {esc(u)}</b>","Проверка URL-кандидатов; код ответа не подтверждает профиль или личность."]
    for x in results:
      state=("HTTP "+str(x["status"])) if x["status"] else "недоступно"
      lines.append(f'• <b>{esc(x["site"])}</b> — {esc(state)} — <a href="{esc(x["url"])}">ссылка</a>')
    if BRAVE_API_KEY:
      data=await brave_search('"'+u+'"')
      web=(data or {}).get("web",{}).get("results",[])[:5]
      lines.append("\n<b>Публичные поисковые совпадения:</b>")
      for x in web: lines.append(f'• <a href="{esc(x.get("url",""))}">{esc(x.get("title","результат"))}</a> — {esc(x.get("description","")[:180])}')
    save(update.effective_user.id,"username",u,{"profiles":results})
    await update.message.reply_text("\n".join(lines),parse_mode=ParseMode.HTML,disable_web_page_preview=True)

async def phone_cmd(update, context):
    raw=" ".join(context.args)
    if not raw: return await update.message.reply_text("Использование: /phone +48123456789")
    try:
      p=phonenumbers.parse(raw,None)
      res={"e164":phonenumbers.format_number(p,phonenumbers.PhoneNumberFormat.E164),
           "region":phonenumbers.region_code_for_number(p),"valid":phonenumbers.is_valid_number(p),
           "possible":phonenumbers.is_possible_number(p),"type":str(phonenumbers.number_type(p))}
      msg=["📱 <b>Телефон</b>",f"E.164: <code>{esc(res['e164'])}</code>",
           f"Регион: {esc(res['region'] or 'не определён')}",f"Тип: {esc(res['type'])}",
           f"Возможен: {res['possible']}",f"Валиден по плану нумерации: {res['valid']}",
           "Не определяет владельца, абонента или точное местоположение."]
    except Exception as e: return await update.message.reply_text("Не удалось разобрать номер: "+esc(e),parse_mode=ParseMode.HTML)
    save(update.effective_user.id,"phone",raw,res)
    await update.message.reply_text("\n".join(msg),parse_mode=ParseMode.HTML)

async def email_cmd(update, context):
    raw=" ".join(context.args).strip()
    if not raw or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",raw):
      return await update.message.reply_text("Использование: /email name@example.com")
    domain=raw.rsplit("@",1)[1].lower()
    mx=await dns_query(domain,"MX"); txt=await dns_query(domain,"TXT"); dmarc=await dns_query("_dmarc."+domain,"TXT")
    spf=[x for x in txt if "v=spf1" in x.lower()]
    dmarc1=[x for x in dmarc if "v=dmarc1" in x.lower()]
    a=await dns_query(domain,"A"); aaaa=await dns_query(domain,"AAAA")
    res={"domain":domain,"mx":mx,"spf":spf,"dmarc":dmarc1,"a":a,"aaaa":aaaa}
    lines=["✉️ <b>Email / домен</b>",f"Адрес: <code>{esc(raw)}</code>",f"MX: {esc('; '.join(mx) or 'не найдено')}",
           f"SPF: {esc('; '.join(spf) or 'не найден')}",f"DMARC: {esc('; '.join(dmarc1) or 'не найден')}",
           f"A: {esc(', '.join(a) or 'нет')}",f"AAAA: {esc(', '.join(aaaa) or 'нет')}",
           "Проверка не подтверждает существование почтового ящика или его владельца."]
    save(update.effective_user.id,"email",raw,res)
    await update.message.reply_text("\n".join(lines),parse_mode=ParseMode.HTML)

async def ip_cmd(update, context):
    raw=" ".join(context.args).strip()
    try:
      ip=ipaddress.ip_address(raw)
      if not ip.is_global: raise ValueError("Разрешены только публичные IP")
      data=await request_json("https://ipwho.is/"+str(ip))
      if not data or data.get("success") is False: raise ValueError("Внешний IP-источник недоступен")
      conn=data.get("connection") or {}; tz=data.get("timezone") or {}
      try: ptr=socket.gethostbyaddr(str(ip))[0]
      except Exception: ptr="не найден"
      res={"ip":str(ip),"country":data.get("country"),"region":data.get("region"),"city":data.get("city"),
           "isp":conn.get("isp"),"org":conn.get("org"),"asn":conn.get("asn"),"timezone":tz.get("id"),"ptr":ptr}
      lines=["🌐 <b>Публичный IP</b>",f"IP: <code>{esc(ip)}</code>",
       f"Страна / регион / город: {esc(res['country'])} / {esc(res['region'])} / {esc(res['city'])}",
       f"ISP: {esc(res['isp'])}",f"Организация: {esc(res['org'])}",f"ASN: {esc(res['asn'])}",
       f"Часовой пояс: {esc(res['timezone'])}",f"PTR: {esc(ptr)}",
       "Геолокация IP приблизительная; это не адрес человека."]
      save(update.effective_user.id,"ip",raw,res)
      await update.message.reply_text("\n".join(lines),parse_mode=ParseMode.HTML)
    except Exception as e: await update.message.reply_text("Ошибка: "+esc(e),parse_mode=ParseMode.HTML)

async def rdap_domain(domain):
    data=await request_json("https://rdap.org/domain/"+quote(domain))
    if not data: return None
    ev=data.get("events",[])
    return {"handle":data.get("handle"),"status":data.get("status",[]),
      "created":next((x.get("eventDate") for x in ev if x.get("eventAction")=="registration"),None),
      "updated":next((x.get("eventDate") for x in ev if x.get("eventAction")=="last changed"),None),
      "expires":next((x.get("eventDate") for x in ev if x.get("eventAction")=="expiration"),None),
      "nameservers":[x.get("ldhName") for x in data.get("nameservers",[]) if x.get("ldhName")][:15]}

async def domain_cmd(update, context):
    raw=" ".join(context.args).strip().lower().rstrip(".")
    if "://" in raw: raw=urlparse(raw).hostname or ""
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",raw):
      return await update.message.reply_text("Использование: /domain example.com")
    dns={}
    for typ in ("A","AAAA","MX","NS","TXT","CAA","SOA"):
      dns[typ]=await dns_query(raw,typ)
    rdap=await rdap_domain(raw)
    certs=await request_json("https://crt.sh/?q=%25."+quote(raw)+"&output=json")
    names=sorted({n.strip().lower() for c in (certs or [])[:1500] for n in c.get("name_value","").splitlines() if n.strip()})
    res={"domain":raw,"dns":dns,"rdap":rdap,"certificate_names":names[:250]}
    lines=[f"🧭 <b>Домен: {esc(raw)}</b>"]
    for typ,vals in dns.items(): lines.append(f"<b>{typ}</b>: {esc('; '.join(vals[:8]) or 'нет данных')}")
    if rdap:
      lines.append("\n<b>RDAP:</b>")
      for k,label in [("created","Создан"),("updated","Изменён"),("expires","Истекает")]:
        if rdap.get(k): lines.append(f"{label}: {esc(rdap[k])}")
      if rdap.get("nameservers"): lines.append("NS: "+esc(", ".join(rdap["nameservers"])))
    lines.append(f"\n<b>Certificate Transparency:</b> найдено имён: {len(names)}")
    lines.extend("• "+esc(x) for x in names[:35])
    if len(names)>35: lines.append(f"… ещё {len(names)-35}")
    lines.append("CT-имена могут быть историческими и не означают, что поддомен сейчас доступен.")
    save(update.effective_user.id,"domain",raw,res)
    await update.message.reply_text("\n".join(lines),parse_mode=ParseMode.HTML,disable_web_page_preview=True)

async def url_cmd(update, context):
    raw=" ".join(context.args).strip()
    if not raw: return await update.message.reply_text("Использование: /url https://example.com")
    url=raw if "://" in raw else "https://"+raw
    try:
      data=await web_probe(url); headers={k.lower():v for k,v in data["headers"].items()}
      body=data["body"].lower(); tech=[]
      for needle,name in [("wp-content","WordPress"),("cdn.shopify.com","Shopify"),("__next_data__","Next.js"),
       ("data-reactroot","React"),("ng-version","Angular"),("/_nuxt/","Nuxt"),("static.wixstatic.com","Wix")]:
        if needle in body: tech.append(name)
      for key,needle,name in [("server","nginx","nginx"),("server","cloudflare","Cloudflare"),("server","apache","Apache"),("x-powered-by","php","PHP")]:
        if needle in headers.get(key,"").lower(): tech.append(name)
      res={"url":url,"status":data["status"],"ips":data["ips"],"headers":data["headers"],"technologies":sorted(set(tech))}
      interesting=["server","content-type","strict-transport-security","content-security-policy","x-frame-options","x-content-type-options","referrer-policy","permissions-policy","location"]
      lines=["🔗 <b>Проверка URL</b>",f"HTTP: {data['status']}",f"IP: {esc(', '.join(data['ips']))}",
       "Технологии (эвристика): "+esc(", ".join(sorted(set(tech))) or "не определены")]
      for h in interesting:
       if h in headers: lines.append(f"{esc(h)}: {esc(headers[h][:250])}")
      lines.append("Редиректы не переходятся. Технологии определяются приблизительно; это не пентест.")
      save(update.effective_user.id,"url",url,res)
      await update.message.reply_text("\n".join(lines),parse_mode=ParseMode.HTML,disable_web_page_preview=True)
    except Exception as e: await update.message.reply_text("Запрос заблокирован или не удался: "+esc(e),parse_mode=ParseMode.HTML)

async def search_cmd(update, context):
    q=" ".join(context.args).strip()
    if not q: return await update.message.reply_text("Использование: /search поисковый запрос")
    if not BRAVE_API_KEY: return await update.message.reply_text("Публичный поиск не включён. Добавь BRAVE_SEARCH_API_KEY в Render Environment. Ключ можно получить у Brave Search API.")
    data=await brave_search(q,8)
    rows=(data or {}).get("web",{}).get("results",[])
    if not rows: return await update.message.reply_text("Нет результатов или поисковый API временно недоступен.")
    lines=["🔎 <b>Публичный веб-поиск</b>"]
    for x in rows:
      lines.append(f'• <a href="{esc(x.get("url",""))}">{esc(x.get("title","Результат"))}</a>\n{esc(x.get("description","")[:240])}')
    save(update.effective_user.id,"search",q,{"results":rows})
    await update.message.reply_text("\n\n".join(lines),parse_mode=ParseMode.HTML,disable_web_page_preview=True)

async def history_cmd(update, context):
    c=db(); rows=c.execute("SELECT kind,qhash,created FROM scans WHERE uid=? ORDER BY id DESC LIMIT 12",(update.effective_user.id,)).fetchall(); c.close()
    if not rows: return await update.message.reply_text("История пока пуста.")
    lines=["🗂 <b>История (последние 12)</b>"]
    for k,h,t in rows: lines.append(f"• {esc(t[:19])} UTC | {esc(k)} | <code>{esc(h)}</code>")
    lines.append("Для приватности сохраняется хеш запроса, а не исходный запрос.")
    await update.message.reply_text("\n".join(lines),parse_mode=ParseMode.HTML)

async def report_cmd(update, context):
    c=db(); row=c.execute("SELECT kind,created,result FROM scans WHERE uid=? ORDER BY id DESC LIMIT 1",(update.effective_user.id,)).fetchone(); c.close()
    if not row: return await update.message.reply_text("Сначала выполни проверку.")
    kind,created,result=row
    report=("OSINT ULTIMATE MAX — REPORT\nUTC: "+created+"\nType: "+kind+"\n\n"+
            json.dumps(json.loads(result),ensure_ascii=False,indent=2))
    f=io.BytesIO(report.encode("utf-8")); f.name="osint_report_"+kind+".txt"
    await update.message.reply_document(f,caption="Последний результат. Данные могут быть неполными и требуют проверки.")

async def start(update, context):
    await update.message.reply_text(
      "🛡 <b>OSINT ULTIMATE MAX</b>\nМодульные проверки открытых источников и публичных технических данных.\n"
      "Выбери инструмент. Команды: /username /phone /email /ip /domain /url /search /history /report",
      parse_mode=ParseMode.HTML,reply_markup=menu())
async def callbacks(update, context):
    q=update.callback_query; await q.answer()
    if q.data=="history": await history_cmd(update,context)
    elif q.data=="report": await report_cmd(update,context)
    elif q.data in HELP: await q.message.reply_text(HELP[q.data])
async def error_handler(update, context):
    log.exception("Update failed",exc_info=context.error)
    if update and update.effective_message:
      await update.effective_message.reply_text("Ошибка обработки. Попробуй позже.")
def main():
    if not TOKEN: raise RuntimeError("BOT_TOKEN is missing")
    app=Application.builder().token(TOKEN).build()
    app.add_handler(CommandHandler(["start","help"],start))
    app.add_handler(CallbackQueryHandler(callbacks))
    for name,fn in [("username",username_cmd),("phone",phone_cmd),("email",email_cmd),
                    ("ip",ip_cmd),("domain",domain_cmd),("url",url_cmd),("search",search_cmd),
                    ("history",history_cmd),("report",report_cmd)]:
      app.add_handler(CommandHandler(name,fn))
    app.add_error_handler(error_handler)
    if WEBHOOK_URL:
      app.run_webhook(listen="0.0.0.0",port=PORT,url_path=WEBHOOK_PATH,
        webhook_url=WEBHOOK_URL.rstrip("/")+"/"+WEBHOOK_PATH,
        secret_token=WEBHOOK_SECRET or None)
    else:
      app.run_polling()
if __name__=="__main__": main()
