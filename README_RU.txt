OSINT ULTIMATE MAX

Возможности:
- Username: HTTP-проверка 42 публичных профильных URL-кандидатов; при наличии Brave Search API — публичные веб-совпадения.
- Phone: формат E.164, регион, возможный/валидный номер и тип по библиотеке нумерации.
- Email: MX, SPF, DMARC, A/AAAA домена.
- IP: страна/регион/город приблизительно, ISP, ASN, организация, часовой пояс, PTR.
- Domain: A/AAAA/MX/NS/TXT/CAA/SOA, RDAP (даты и NS), Certificate Transparency.
- URL: HTTP-статус, публичные IP, заголовки безопасности, грубое определение технологий; редиректы не выполняются, private/reserved IP блокируются.
- Search: публичный веб-поиск через Brave Search API, если настроен ключ.
- History: список последних запросов в хешированном виде.
- Report: экспорт последнего результата в TXT.

Установка:
1) Заменить bot.py и requirements.txt в GitHub.
2) Render Environment: BOT_TOKEN = токен бота (Secret); TELEGRAM_WEBHOOK_TOKEN = случайный секрет для webhook (не токен бота).
3) Необязательно: BRAVE_SEARCH_API_KEY = ключ Brave Search API для /search и расширения /username.
4) Для текущего Render Web Service оставь RENDER_EXTERNAL_URL автоматически; для Telegram webhook используется путь /tg-hook.
5) Deploy.

Команды:
 /start
 /username nickname
 /phone +48123456789
 /email user@example.com
 /ip 8.8.8.8
 /domain example.com
 /url https://example.com
 /search query
 /history
 /report

Безопасность/ограничения:
Только открытые источники и публичные технические сведения. Нет утечек, паролей, взлома, закрытых баз или установления личности владельца аккаунта/номера. HTTP-статус профиля не подтверждает его существование. Геолокация IP приблизительна. Внешние сервисы могут ограничивать запросы. URL-анализ — не пентест.
Не публикуй BOT_TOKEN и API-ключи в чатах или GitHub; храни их в Render Environment как Secret.
