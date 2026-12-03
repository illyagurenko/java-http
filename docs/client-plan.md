# План реализации HTTP-клиента

Клиент реализуем на JDK 21. Новые классы размещаем в `src/main/java/io/fusionauth/http/client/`, тесты TestNG — в соответствующем пакете под `src/test/java/io/fusionauth/http/client/`. В репозитории уже есть сервер в `server/`, общие HTTP-типы, потоки в `io/`, утилиты в `util/` и TLS-утилиты в `security/`. Сервер и его тесты используем через существующие интерфейсы. Для доступа к клиенту с module path на этапе реализации добавим `exports io.fusionauth.http.client;` в `module-info.java`. Внутренние компоненты оставим с пакетным доступом.

За синтаксис и семантику HTTP отвечают RFC 9112 и 9110. Они заменяют соответствующие части RFC 7230, 7231 и 7235. RFC 9111 заменяет RFC 7234. Пул переиспользует транспорт, а кэширование HTTP-ответов выходит за рамки требований. [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) · [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) · [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111)

## 1. Ядро HTTP/1.1

**Классы и переиспользование**

- Создать `HTTPClient`, `HTTPClientConfiguration`, `HTTPRequestBuilder`, `HTTPResponse`, внутренние `ClientRequest`, `Connection`, `RequestWriter`, `ResponseParser` и `ResponseBody`. Builder создаёт снимок запроса, клиент выполняет обмен, парсер отделяет заголовки от тела. Сначала один обмен владеет одним TCP-соединением.
- Взять методы из `HTTPMethod`, значения из `HTTPValues`, проверки допустимых байтов и разбор параметров заголовков из `HTTPTools` там, где их контракт подходит. `HTTPTools.parseRequestPreamble` и `writeResponsePreamble` относятся к серверному направлению обмена. Клиенту нужны собственные запись запроса и чтение ответа. Серверные `HTTPRequest` и `HTTPResponse` используем в обработчиках интеграционных тестов.
- Использовать `io.PushbackInputStream` для сохранения байтов, прочитанных вперёд. Для `FixedLengthInputStream` проверять число фактически полученных байтов и считать ранний EOF ошибкой. Для `ChunkedInputStream` проверить полноту терминатора и трейлеров, сохранение прочитанных вперёд байтов и ограничение метаданных. Сейчас ранний EOF возвращает `-1` и для незавершённого chunked-тела. Проверить адаптер транспорта, который превращает EOF до завершения парсера в исключение. Если существующий API не позволяет обеспечить строгий framing с ограниченной памятью, согласовать минимальное расширение общего декодера перед его изменением.

**Протокол и владение ресурсами**

- Записывать request line с исходными экранированными path/query, `/` для пустого пути, `Host` с учётом порта и IPv6, CRLF и контролируемый клиентом framing. Поддержать GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS. Проверять URI и заголовки до записи, сохранять отдельные значения повторяющихся полей, искать заголовки без учёта регистра. Ограничить статусную строку, заголовки и число промежуточных ответов.
- Пропускать промежуточные 1xx до финального ответа. Для 101 завершать обмен ошибкой неподдерживаемой смены протокола. Обработать HEAD, 204 и 304 без чтения тела. Поддержать фиксированную длину, chunked и тело до EOF. При несовместимых границах сообщения, неподдерживаемом transfer coding или неполном теле закрывать соединение с ошибкой. При корректном теле до EOF соединение исчерпано.
- Ответ возвращается после финальных заголовков. `bodyAsString()` читает тело целиком с пределом на буфер, учитывает charset из `Content-Type` и использует UTF-8 по умолчанию. `HTTPResponse.close()` освобождает ресурс и допускает повторный вызов. Чтение строки закрывает тело и при успехе, и при ошибке. Вызывающий закрывает ответ, если тело не дочитано. Вызовы чтения потребляют тело однократно.

**Публичные сигнатуры**

```java
// HTTPClient implements AutoCloseable
public HTTPClient();
public HTTPClient(HTTPClientConfiguration configuration);
public HTTPRequestBuilder request(HTTPMethod method, String url);
public HTTPResponse get(String url) throws IOException;
public HTTPRequestBuilder post(String url);
public HTTPRequestBuilder put(String url);
public HTTPRequestBuilder delete(String url);
public HTTPRequestBuilder patch(String url);
public HTTPRequestBuilder head(String url);
public HTTPRequestBuilder options(String url);
public void close();

// HTTPClientConfiguration
public HTTPClientConfiguration();
public HTTPClientConfiguration withConnectTimeout(Duration timeout);
public HTTPClientConfiguration withReadTimeout(Duration timeout);
public HTTPClientConfiguration withMaxBufferedBodyBytes(int limit);

// HTTPRequestBuilder
public HTTPRequestBuilder header(String name, String value);
public HTTPRequestBuilder body(String body);
public HTTPRequestBuilder body(byte[] body);
public HTTPResponse execute() throws IOException;

// HTTPResponse implements AutoCloseable
public int statusCode();
public URI uri();
public Map<String, List<String>> headers();
public Optional<String> header(String name);
public String bodyAsString() throws IOException;
public void close();
```

Методы `with…` возвращают конфигурацию для цепочки вызовов. Конструктор клиента фиксирует снимок. Методы `headers()` и `header()` дают доступ к исходным заголовкам ответа, причём `header()` возвращает первое значение.

**Тесты**

- Unit: снимки конфигурации и запроса, копирование массива, URI с IPv6 и экранированными параметрами, запись каждого метода, проверка имён и значений заголовков, подбор charset, лимиты буфера и заголовков. Таблица границ тела для HEAD, 204, 304, 1xx, Content-Length, chunked и EOF.
- Интеграционные: локальный `server.HTTPServer` на выделенном порту принимает все семь методов и проверяет query, заголовки и тело. Независимая loopback-фикстура на `ServerSocket` отдаёт фрагментированные заголовки и тело, несколько 1xx, chunked с трейлерами, ответ до EOF и усечённый ответ. Проверить закрытие сокета при раннем закрытии ответа.

## 2. Виртуальные потоки и пул соединений

**Классы и переиспользование**

- Добавить внутренние `ConnectionPool`, `Route`, `ConnectionLease` и `PlainTransport`. Расширить `Connection` транспортным интерфейсом для будущих TLS и прокси. Пул индексирует соединения по схеме, хосту и эффективному порту. Состав ключа расширим на этапах 3 и 5. Повторно использовать обмен и framing этапа 1. Из серверного слоя взять `CountingInstrumenter` или `ThreadSafeCountingInstrumenter` для наблюдения в тестах через существующий интерфейс, а физические TCP-подключения считать на стороне loopback-фикстуры.
- Запускать синхронные и асинхронные запросы через один путь обмена с исполнителем `Executors.newVirtualThreadPerTaskExecutor()`. Синхронный API ждёт тот же результат, при прерывании отменяет операцию и сохраняет флаг прерывания. Асинхронный API связывает `CompletableFuture.cancel` с остановкой задачи и закрытием её сокета. Если ответ готов одновременно с отменой и теряет возможность быть доставленным, закрыть его. После успешной выдачи ответа тело закрывает потребитель. На Java 21 исключить блокирующий I/O внутри `synchronized`. [JEP 444](https://openjdk.org/jeps/444) · [Virtual Threads, Java 21](https://docs.oracle.com/en/java/javase/21/core/virtual-threads.html)
- Ограничить число открытых и создаваемых соединений суммарно и на маршрут, ввести ожидание слота и удаление просроченных idle-соединений. Одно соединение обслуживает один обмен за раз. Возвращать его в пул после подтверждённого завершения framing и при разрешённом keep-alive. При досрочном закрытии ответа, таймауте, `Connection: close` или ошибке закрывать соединение и освобождать слот ровно один раз. `HTTPClient.close()` прекращает приём запросов, будит ожидающих, отменяет задачи и закрывает активные и свободные соединения.
- Отдельные таймауты применяются к TCP connect, ожиданию слота и отсутствию прогресса чтения или записи. Для чтения использовать `SO_TIMEOUT` там, где он применим. Для блокирующей записи задать отслеживаемый дедлайн и закрывать тот же сокет по истечении. Отменять таймер по завершении и проверять идентификатор операции, чтобы старый таймер не затронул следующую аренду. Отдельно документировать границы таймаута TCP connect и системного DNS.

**Публичные сигнатуры**

```java
// HTTPClient
public CompletableFuture<HTTPResponse> getAsync(String url);

// HTTPRequestBuilder
public CompletableFuture<HTTPResponse> executeAsync();

// HTTPClientConfiguration
public HTTPClientConfiguration withWriteTimeout(Duration timeout);
public HTTPClientConfiguration withMaxConnectionsPerHost(int max);
public HTTPClientConfiguration withMaxConnections(int max);
public HTTPClientConfiguration withPoolAcquireTimeout(Duration timeout);
public HTTPClientConfiguration withIdleConnectionTimeout(Duration timeout);
```

**Тесты**

- Unit: выдача и возврат аренды, лимиты с учётом открываемых соединений, очистка при ошибке открытия, истечение idle по управляемым часам, отмена ожидающего и гонки отмены, таймера и закрытия. Проверить `Thread.currentThread().isVirtual()` внутри обоих путей обмена.
- Интеграционные: серия запросов использует один TCP-сеанс после полного чтения, конкурентные запросы соблюдают лимит пула, недочитанный ответ удерживает слот до закрытия, отмена при чтении освобождает сокет, следующий запрос проходит. Фикстура с управляемым прогрессом записи проверяет таймаут и восстановление пула. Нагрузочный smoke-тест сверяет число запросов и подключений.

## 3. HTTPS через SSLEngine

**Классы и переиспользование**

- Добавить внутренние `SSLEngineFactory` и `TLSConnection` как реализацию транспортного интерфейса. Для тестовых сертификатов взять `SecurityTools.parseCertificate`, `parsePrivateKey`, `clientContext` и `serverContext`. Поднимать HTTPS через `HTTPListenerConfiguration` и `HTTPServer`. Клиент передаёт контекст через конфигурацию или использует доверие JVM по умолчанию.
- Настраивать `SSLEngine` в client mode с хостом и портом назначения, HTTPS endpoint identification, SNI для DNS-имён и ALPN для HTTP/1.1. Отсутствие результата ALPN допускает HTTP/1.1. Проверять результат согласования, сохранять непрочитанные байты при частичных операциях, обрабатывать `NEED_WRAP`, `NEED_UNWRAP`, `NEED_UNWRAP_AGAIN`, `NEED_TASK`, `FINISHED`, `NOT_HANDSHAKING` и статусы результата. Вести отдельные ограниченные сетевые и прикладные буферы. Проверять прогресс при handshake и post-handshake сообщениях, поддерживать `close_notify` и обнаруживать неожиданный TLS EOF.
- Ограничить handshake отдельным таймаутом и применять I/O-дедлайны транспорта. Пул переиспользует установленный TLS-сеанс вместе с TCP-соединением в пределах маршрута и фиксированной политики TLS клиента. По умолчанию разрешить TLS 1.2/1.3. TLS 1.0/1.1 разрешаются только явным выбором версии и при поддержке политики JSSE в среде запуска. Библиотека не меняет глобальные security properties. [SSLEngine, Java 21](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/javax/net/ssl/SSLEngine.html) · [JSSE Reference Guide](https://docs.oracle.com/en/java/javase/21/security/java-secure-socket-extension-jsse-reference-guide.html)

**Публичные сигнатуры**

```java
// HTTPClientConfiguration
public HTTPClientConfiguration withSSLContext(SSLContext context);
public HTTPClientConfiguration withTlsProtocols(String... protocols);
public HTTPClientConfiguration withTlsHandshakeTimeout(Duration timeout);
```

**Тесты**

- Unit: параметры движка, проверка запрошенных протоколов, SNI для DNS и отсутствие SNI для IP, неподдерживаемый ALPN, переходы автомата с частичными записями, underflow/overflow, delegated tasks и ограничение размера буферов.
- Интеграционные: TLS 1.2 и 1.3 с доверенным самоподписанным сертификатом, отдельные случаи недоверенного сертификата и несовпадения SAN, истечение handshake, нормальное и обрывочное закрытие TLS, повторное использование одного HTTPS-соединения. Для TLS 1.0/1.1 проверить запрет при стандартной политике и согласование каждой версии в отдельной тестовой JVM с совместимой политикой и шифрами.

## 4. Редиректы, cookies, сжатие, streaming и multipart

**Классы и переиспользование**

- Добавить внутренние `RedirectHandler`, `ContentCoding`, `RequestBody`, `MultipartBody` и публичные `CookieStore`, `MultipartBodyBuilder`. Применять `Cookie.fromResponseHeader` отдельно к каждому полю и `Cookie.toRequestHeader` при отправке. Хранить копии mutable-объектов. `HTTPValues` и `HTTPTools.parseHeaderValue` использовать для заголовков и параметров. `ChunkedOutputStream` применять через обёртку, которая при закрытии кодировщика оставляет соединение открытым. У существующего `ChunkedOutputStream.close()` закрывается delegate. `MultipartStream` читает multipart, поэтому применяется на принимающей стороне теста через серверный API. Для клиента добавить потоковую запись частей.
- Следовать 301, 302, 303, 307 и 308 при валидном `Location`. Разрешать относительный URI относительно текущего ответа, ограничивать цепочку и обнаруживать циклы. Для 301/302 преобразовывать POST в GET, для 303 сохранять HEAD и для остальных методов использовать GET. Для 307/308 сохранять метод и тело. Если переход требует повторного чтения одноразового тела, вернуть исходный ответ. При смене origin снимать `Authorization` и заданный вручную `Cookie`, пересчитывать `Host` и автоматические cookies. По умолчанию запрещать HTTPS → HTTP и возвращать ответ редиректа. Перед новым обменом освобождать промежуточный ответ с ограниченным дочитыванием или закрытием соединения.
- Хранить cookies по имени, домену и пути, отдельно учитывать host-only, `Secure`, default path, срок жизни и приоритет `Max-Age` над `Expires`. Применять доменные ограничения, правило против public suffix и отбор по пути. Для одноимённых cookies сохранять порядок по длине пути и времени создания. Обновлять хранилище на каждом ответе, включая промежуточные. Документировать область поддержки атрибутов браузерного контекста и правило, по которому явный `Cookie` заменяет автоматический на текущем переходе. [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265)
- Предлагать gzip и deflate в `Accept-Encoding`, декодировать тело после transfer framing в обратном порядке перечисленных content codings. Сжатие запроса включать явно, использовать zlib-обёртку для deflate и chunked при неизвестной сжатой длине. Завершать компрессор до финального чанка. На повреждённом или неподдерживаемом кодировании возвращать ошибку чтения. Сохранять wire-заголовки, в том числе `Content-Length`, поэтому при декодировании длина потока может отличаться. Возвращать аренду после подтверждения конца framing и завершения декодирования.
- Файлы читать и писать порциями, ограничить буферы и сохранить обратное давление. Строки, массивы и файлы являются источниками повторяемых тел при неизменных данных. `InputStream` одноразовый, клиент закрывает его после передачи владения начатому запросу. До запуска его закрывает вызывающий. Проверить заявленную длину и применять chunked при длине `-1`. Multipart генерирует boundary и пишет заголовки частей, поля и файлы последовательно. Проверять имена полей и файлов, учитывать кодировку и экранирование. `saveBody` пишет через временный файл рядом с назначением и убирает его при ошибке. [RFC 7578](https://www.rfc-editor.org/rfc/rfc7578)

**Публичные сигнатуры**

```java
// HTTPClientConfiguration
public HTTPClientConfiguration withFollowRedirects(boolean enabled);
public HTTPClientConfiguration withMaxRedirects(int max);
public HTTPClientConfiguration withCookieStore(CookieStore store);

// HTTPClient
public CookieStore cookieStore();

// CookieStore
public CookieStore();
public List<Cookie> cookiesFor(URI uri);
public void clear();

// HTTPRequestBuilder
public HTTPRequestBuilder body(Path file);
public HTTPRequestBuilder body(InputStream stream, long length);
public HTTPRequestBuilder compressBody(String encoding);
public HTTPRequestBuilder multipart(MultipartBodyBuilder form);

// MultipartBodyBuilder
public MultipartBodyBuilder();
public MultipartBodyBuilder field(String name, String value);
public MultipartBodyBuilder file(String fieldName, Path file, String contentType);

// HTTPResponse
public InputStream bodyAsStream();
public long saveBody(Path destination) throws IOException;
```

`bodyAsStream()`, `saveBody()` и `bodyAsString()` используют одно тело. Поток закрывает вызывающий, закрытие потока освобождает ответ. `saveBody()` возвращает число декодированных байтов. Для `compressBody` использовать значения из `HTTPValues.ContentEncodings` для gzip и deflate. Сжатие запроса по умолчанию выключено. Multipart фиксирует снимок списка частей при подготовке запроса.

**Тесты**

- Unit: таблица 3xx, относительные URI, циклы, лимит, чистка заголовков, replay только для повторяемых тел. CookieStore проверяется управляемыми часами и таблицей доменов, путей и сроков. Проверить Secure, замену, удаление, сортировку и защиту от изменений копий. Для gzip/deflate проверить порядок слоёв, испорченные данные и лимит буферизации декодированной строки. Для multipart сравнить wire-представление, включая пустые части и экранированные имена.
- Интеграционные: два локальных origin для смены контекста авторизации и cookies, цепочка с `Set-Cookie`, HTTPS → HTTP, gzip/deflate в обе стороны через сервер проекта. Передать большой файл с известной и неизвестной длиной, сверить хеши, проверить удаление частичного файла и возврат соединения. POST multipart принять существующим серверным обработчиком и сверить метаданные и байты частей. Провести отдельный прогон больших тел с фиксированным heap.

## 5. Basic/Digest и HTTP/SOCKS-прокси

**Классы и переиспользование**

- Добавить публичные `Authenticator`, `BasicAuthenticator`, `DigestAuthenticator`, `AuthenticationChallenge`, `AuthenticationRequest`, `ProxyConfiguration` и внутренние `ProxyHandler`, `ChallengeParser`. Взять `HTTPMethod.CONNECT`, имеющиеся имена заголовков и статусы из `HTTPValues`, использовать JDK Base64 и MessageDigest. `HTTPTools.parseHeaderValue` подходит для обычных параметров, а список challenge со строками в кавычках и запятыми разбирается специализированным парсером.
- Обрабатывать 401 и 407 отдельными настройками и ограниченными повторами после получения challenge. Повторять запрос с телом при доступном replay, закрывать промежуточные ответы и перед каждым новым переходом проверять область действия credentials. Для Basic учитывать `charset=UTF-8` и документировать поведение без charset. Для Digest реализовать согласование алгоритма и qop, `nonce`, `cnonce`, атомарный `nc`, `opaque` и ограниченный повтор при `stale`. Покрыть SHA-256, SHA-512-256, MD5 и их sess-варианты, `auth` и legacy без qop. `auth-int` использовать для повторяемого тела с потоковым хешированием фактических байтов после content encoding и до transfer framing. При недоступном qop оставить challenge вызывающему. [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617) · [RFC 7616](https://www.rfc-editor.org/rfc/rfc7616)
- Через HTTP-прокси отправлять HTTP в absolute-form, для HTTPS использовать CONNECT в authority-form и запускать TLS только после 2xx. Применить фазовые таймауты и сохранить байты после заголовков туннеля. Для успешного CONNECT граница ответа проходит по концу заголовков. Для 407 использовать обычный framing. `Proxy-Authorization` передавать на прокси-участке, origin credentials — только в запросе назначения. Область применения Basic по незашифрованному каналу описать в API. [RFC 9110, CONNECT](https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6) · [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112)
- Для SOCKS5 использовать `Socket(java.net.Proxy)` и адрес назначения без локального разрешения для имён, которые должен разрешить прокси. Проверить контракт JDK для маршрутизации, таймаутов и отмены. Обязательный режим — SOCKS5 без аутентификации. Basic/Digest относятся к HTTP, включая 407. Ключ пула включает origin, прокси и режим туннеля. При редиректе маршрут определяется заново. [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928)

**Публичные сигнатуры**

```java
// HTTPClientConfiguration
public HTTPClientConfiguration withAuthenticator(URI origin, Authenticator authenticator);
public HTTPClientConfiguration withProxy(ProxyConfiguration proxy);

// ProxyConfiguration
public ProxyConfiguration(String host, int port); // HTTP
public static ProxyConfiguration socks(String host, int port); // SOCKS5
public ProxyConfiguration withAuthenticator(Authenticator authenticator);

// Authenticator — функциональный интерфейс
Optional<String> authorize(AuthenticationRequest request,
                           List<AuthenticationChallenge> challenges) throws IOException;

// Публичные records, входные списки и карты копируются.
// AuthenticationRequest содержит URI, метод, фактический request-target и роль прокси.
// digestEntity возвращает пустой Optional для одноразового тела.
public record AuthenticationRequest(URI uri, HTTPMethod method, String requestTarget,
                                    boolean proxy, EntityDigest entityDigest) {
  public Optional<byte[]> digestEntity(String algorithm) throws IOException;
  public interface EntityDigest {
    Optional<byte[]> digest(String algorithm) throws IOException;
  }
}
public record AuthenticationChallenge(String scheme, Map<String, String> parameters) {}

// BasicAuthenticator и DigestAuthenticator реализуют Authenticator.
public BasicAuthenticator(String username, char[] password);
public DigestAuthenticator(String username, char[] password);
```

В конфигурации клиента authenticator привязывается к явно указанному origin, а в конфигурации прокси — к его адресу. Секреты копируются из переданного массива и исключаются из диагностического вывода. При смене origin предыдущая аутентификация прекращается.

**Тесты**

- Unit: несколько challenge в одном или нескольких полях, кавычки и запятые, charset Basic, векторы Digest, алгоритмы, sess, qop, `stale`, параллельный `nc`, пустое и сжатое тело при `auth-int`. Проверить ключи маршрутов, форматы request-target, ограничение попыток и остановку при одноразовом теле.
- Интеграционные: локальный сервер возвращает 401 для Basic и Digest, затем проверяет заголовок и тело. Локальный HTTP-прокси проверяет absolute-form, 407, CONNECT и независимые credentials. TLS через CONNECT проверяется до сервера назначения с доверенным сертификатом. SOCKS5-фикстура проверяет адрес назначения, удалённое разрешение имени, HTTP и HTTPS через один тип прокси, отказ и таймаут. Проверить отсутствие утечки credentials при редиректе между origin и из прокси в origin.

## 6. Пограничные случаи, нагрузка и документация

**Классы и переиспользование**

- Новые рабочие компоненты на этапе не требуются. Создать тесты `ClientFailureTest`, `ClientLifecycleTest`, `ClientPerformanceTest` и фикстуры внутри тестового пакета клиента. Использовать текущие форматы TestNG, локальные серверные обработчики и тестовые сертификаты. Для межсерверной проверки можно поднять серверы с известными маршрутами из `load-tests/`. Их текущие сценарии измеряют серверы, поэтому клиентскую нагрузку запускает отдельный тест с новым `HTTPClient`.
- Зафиксировать политику транспорта при устаревшем idle-сокете. Допустить не более одной повторной попытки для идемпотентного запроса с повторяемым телом при сбое повторно используемого соединения до получения ответа. В случаях, где обработка запроса могла начаться, возвращать ошибку при отсутствии подтверждённых условий безопасного повтора. Для POST/PATCH проверять единственную отправку при неопределённом исходе. Все исходы должны оставлять пул пригодным к следующему запросу.

**Публичные сигнатуры и документация**

На этом этапе закрепить сигнатуры этапов 1–5. Описать `IOException` и её подтипы при сбоях транспорта и протокола, `SocketTimeoutException` при истечении таймаутов, `SSLException` при TLS-сбоях, исключительное завершение и отмену future. В Javadoc описать параметры, результаты, исключения, владение ресурсами, потокобезопасность клиента и правила использования builder/ответа. Добавить проверяемые на JDK 21 примеры GET, JSON POST, async, конфигурации прокси, загрузки и скачивания файла, multipart, cookies, аутентификации и доверенного HTTPS.

```java
try (HTTPClient client = new HTTPClient();
     HTTPResponse response = client.get("https://api.example.com/users")) {
  System.out.println(response.bodyAsString());
}

try (HTTPClient client = new HTTPClient();
     HTTPResponse response = client.post("https://api.example.com/users")
         .header("Content-Type", "application/json")
         .body("{\"name\":\"John\"}")
         .execute()) {
  System.out.println(response.statusCode());
}
```

**Тесты и приёмка**

- Unit: таблицы усечённых и некорректных ответов, лимиты framing, переполнение Content-Length, отказ записи и чтения, освобождение ресурсов при ошибке и повторном закрытии. Проверить устаревший idle, отсутствие повтора одноразового тела, гонки таймеров, отмены и закрытия клиента.
- Интеграционные: loopback-сценарии connect/read/write/pool/handshake timeout, reset до и после заголовков, закрытие между запросами, усечение Content-Length и chunked, некорректные status line и headers. Для проверки TCP connect timeout использовать управляемую сеть либо отдельный профиль. Проверить внешнее приложение на module path, компиляцию примеров Javadoc и совместимость с сервером проекта.
- Нагрузка: при одинаковых данных и параллелизме измерить HTTP и HTTPS, холодные подключения и повторное использование, малые запросы и большие файлы. Собирать RPS, p50/p95/p99, число TCP-подключений и TLS-handshake, ошибки, heap и наблюдения JFR о pinning. Указать JDK, ОС, heap, параметры пула, время прогрева и число прогонов. Критерии — keep-alive уменьшает число подключений, память на потоковый обмен ограничена при росте файла, после отмен и ошибок сокеты и слоты освобождаются. Абсолютные показатели фиксировать в отчёте с условиями замера.
- На JDK 21 выполнить стандартный Maven TestNG с настройками из `AGENTS.md`. Maven исключает группы `performance` и `timeouts`. Прогнать их через полный `sb test` на Linux и выполнить CI-команду `sb clean int --excludePerformance --excludeTimeouts`. На Windows повторить исходную конфигурацию IDEA `Java HTTP TestNG` и сопоставить результаты старых тестов с базой 7 001 из 7 015. Для прежних 14 падений сверить названия и исключения, отдельно диагностировать любое новое падение. Цель приёмки — зелёные клиентские тесты, зелёный стандартный прогон CI и отсутствие регрессий в существующих тестах.
- Сверить стиль соседних классов и выполнить `git diff --check HEAD -- src docs`. В текущих Maven, Savant и CI Checkstyle не настроен. Проверить Javadoc, примеры и отчёты, затем выполнить указание `AGENTS.md` о коммите и публикации изменений реализации после прогона тестов.
