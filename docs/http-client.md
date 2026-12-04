# HTTP-клиент java-http на JDK 21

Клиент выполняет HTTP/1.1-запросы по HTTP и HTTPS. Один экземпляр `HTTPClient` можно использовать из нескольких потоков. Он выполняет обмены в виртуальных потоках и хранит соединения в пуле. Конфигурация копируется при создании клиента. Изменяемый `HTTPRequestBuilder` предназначен для последовательного использования.

При сборке приложения на module path добавьте библиотеку в зависимости и объявите `requires io.fusionauth.http;` в модуле приложения. Классы клиентского API находятся в пакете `io.fusionauth.http.client`.

## Примеры

Ниже методы для серверов, у которых настроены указанные маршруты. Каждый пример закрывает клиент и полученный ответ.

```java
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Duration;

import io.fusionauth.http.client.BasicAuthenticator;
import io.fusionauth.http.client.CookieStore;
import io.fusionauth.http.client.DigestAuthenticator;
import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.MultipartBodyBuilder;
import io.fusionauth.http.client.ProxyConfiguration;
import io.fusionauth.http.security.SecurityTools;

class ClientExamples {
  static String get(URI endpoint) throws IOException {
    try (var client = new HTTPClient();
         var response = client.get(endpoint.toString())) {
      return response.bodyAsString();
    }
  }

  static int postJson(URI endpoint) throws IOException {
    try (var client = new HTTPClient();
         var response = client.post(endpoint.toString())
             .header("Content-Type", "application/json")
             .body("{\"name\":\"John\"}")
             .execute()) {
      return response.statusCode();
    }
  }

  static String async(URI endpoint) throws IOException {
    try (var client = new HTTPClient()) {
      var future = client.getAsync(endpoint.toString());
      // Пока запрос выполняется, вызывающий может выполнять другую работу.
      try (var response = future.join()) {
        return response.bodyAsString();
      }
    }
  }

  static int proxyAndTimeouts(URI endpoint, char[] proxyPassword) throws IOException {
    var proxy = new ProxyConfiguration("proxy.example.com", 8080)
        .withAuthenticator(new BasicAuthenticator("proxy-user", proxyPassword));
    var config = new HTTPClientConfiguration()
        .withProxy(proxy)
        .withConnectTimeout(Duration.ofSeconds(3))
        .withReadTimeout(Duration.ofSeconds(10))
        .withWriteTimeout(Duration.ofSeconds(10))
        .withPoolAcquireTimeout(Duration.ofSeconds(3))
        .withTlsHandshakeTimeout(Duration.ofSeconds(5));
    try (var client = new HTTPClient(config);
         var response = client.get(endpoint.toString())) {
      return response.statusCode();
    }
  }

  static long streamFile(URI endpoint, Path source, Path destination) throws IOException {
    try (var client = new HTTPClient();
         var response = client.post(endpoint.toString())
             .header("Content-Type", "application/octet-stream")
             .body(source)
             .execute()) {
      return response.saveBody(destination);
    }
  }

  static long download(URI endpoint, Path destination) throws IOException {
    try (var client = new HTTPClient();
         var response = client.get(endpoint.toString());
         var input = response.bodyAsStream();
         var output = Files.newOutputStream(destination)) {
      return input.transferTo(output);
    }
  }

  static int uploadForm(URI endpoint, Path file) throws IOException {
    var form = new MultipartBodyBuilder()
        .field("label", "Отчёт")
        .file("attachment", file, "application/octet-stream");
    try (var client = new HTTPClient();
         var response = client.post(endpoint.toString()).multipart(form).execute()) {
      return response.statusCode();
    }
  }

  static int authenticated(URI origin, char[] password, CookieStore store) throws IOException {
    var authenticator = new DigestAuthenticator("app-user", password);
    var config = new HTTPClientConfiguration()
        .withAuthenticator(origin, authenticator)
        .withCookieStore(store)
        .withMaxRedirects(5);
    try (var client = new HTTPClient(config);
         var response = client.get(origin.resolve("/status").toString())) {
      return response.statusCode();
    }
  }

  static int trustedHttps(URI endpoint, Path rootCertificate) throws IOException, GeneralSecurityException {
    var certificate = SecurityTools.parseCertificate(Files.readString(rootCertificate));
    var config = new HTTPClientConfiguration().withSSLContext(SecurityTools.clientContext(certificate));
    try (var client = new HTTPClient(config);
         var response = client.get(endpoint.toString())) {
      return response.statusCode();
    }
  }
}
```

Для SOCKS5 используйте `ProxyConfiguration.socks("proxy.example.com", 1080)`. Метод `withCredentials(user, password)` добавляет аутентификацию для этого протокола. Таймаут подключения ограничивает TCP connect, а DNS-разрешение выполняет среда. Таймаут TLS начинается после TCP-подключения или установки туннеля. Для тела HTTPS проверяются цепочка доверия и имя назначения.

## Тела, ошибки и повторы

- Поток ответа принадлежит вызывающему. Выберите один способ чтения из `bodyAsStream()`, `bodyAsString()` и `saveBody(Path)`. Полное чтение может вернуть соединение в пул. Ранний `close()` освобождает сокет и слот. `bodyAsString()` ограничен числом декодированных байтов, заданным через `withMaxBufferedBodyBytes`.
- `body(Path)` читает файл порциями. Держите файл неизменным во время отправки и возможных повторов. Для `body(InputStream, long)` вызывающий владеет потоком до вызова `execute()` или `executeAsync()`. После запуска поток закрывает клиент. Длина `-1` включает chunked. `compressBody("gzip")` и `compressBody("deflate")` включают сжатие запроса. Для ответа клиент распаковывает поддерживаемый `Content-Encoding` автоматически.
- Статусы 4xx и 5xx доступны через `statusCode()`. Ошибки транспорта и протокола передаются через `IOException`, таймауты через `SocketTimeoutException`, ошибки TLS через `SSLException`. Асинхронный запрос завершает future с той же причиной. `join()` оборачивает её в `CompletionException`, а `get()` — в `ExecutionException`.
- Отмена незавершённого future закрывает его активное соединение. Когда future уже доставил заголовки, закрывайте полученный ответ. Закрытие клиента отменяет незавершённые запросы и закрывает активные и простаивающие соединения.
- Клиент допускает один повтор после EOF или сброса использованного соединения, когда запись завершилась и ещё не получен первый байт HTTP-ответа. Повтор возможен для GET, HEAD, OPTIONS, PUT и DELETE при повторяемом теле. Незавершённая запись, частичный ответ, таймаут или одноразовое тело завершают обмен ошибкой. POST и PATCH в этом сценарии отправляются один раз.

Роли классов и порядок обмена описаны в [справочнике компонентов](http-client-components.md). Политика промежуточных ответов, cookies и содержимого описана в [отчёте этапа 4](../4etap.md), настройки авторизации и прокси — в [отчёте этапа 5](../5etap.md).
