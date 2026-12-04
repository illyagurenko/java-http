# Этап 5. Basic, Digest и HTTP/SOCKS5-прокси

Клиент поддерживает авторизацию на сервере назначения и отдельно на HTTP-прокси. HTTP через прокси использует абсолютный URI в строке запроса. Для HTTPS HTTP-прокси устанавливает туннель методом CONNECT, а SOCKS5 устанавливает TCP-туннель для обеих схем. В обоих случаях TLS согласуется существующим `SSLEngine` с сервером назначения.

## Как задать авторизацию

- `HTTPClientConfiguration.withAuthenticator(URI, Authenticator)` привязывает настройку к конкретным схеме, имени хоста и порту. Смена любого из этих компонентов при редиректе меняет область авторизации.
- `HTTPRequestBuilder.authenticator(Authenticator)` переопределяет эту настройку для одного запроса. Переопределение действует при редиректах внутри того же origin. Явный `Authorization` имеет приоритет над автоматической авторизацией.
- `BasicAuthenticator` обычно ждёт 401 и предложение Basic. Метод `preemptive()` разрешает отправить заголовок сразу. При `charset=UTF-8` используются UTF-8-байты, в остальных поддерживаемых случаях — ISO-8859-1. Basic кодирует пароль обратимым Base64, поэтому для конфиденциальности нужен защищённый канал. [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617)
- `DigestAuthenticator` разбирает `realm`, `nonce`, `opaque`, `algorithm` и `qop`. Поддерживаются MD5, SHA-256, SHA-512-256 и их варианты `-sess`. Из совместимых предложений клиент выбирает наиболее сильный алгоритм. Он генерирует случайный `cnonce` и атомарно увеличивает счётчик `nc` для данного nonce.
- Для `qop=auth` хеш учитывает метод и фактический request-target. Для `qop=auth-int` клиент дополнительно хеширует отправляемое тело после gzip/deflate и перед chunked framing, читая источник порциями. Для предложения без `qop` доступен совместимый расчёт Digest. Неподдерживаемые параметры оставляют исходный ответ вызывающему. [RFC 7616](https://www.rfc-editor.org/rfc/rfc7616)

`Authenticator` — функциональный интерфейс. Своя реализация получает `AuthenticationRequest` и неизменяемый список `AuthenticationChallenge`. В запросе доступны метод, фактический request-target, признак прокси и вычисление хеша тела. Пустой список предлагает предварительную авторизацию. Значение результата отправляется целиком как значение HTTP-заголовка.

Для 401 и 407 используются независимые счётчики попыток. Клиент выполняет один повтор после совместимого challenge. Дополнительный повтор возможен только для Digest со `stale=true` и новым nonce. Одноразовое тело, уже отправленное через `InputStream`, не передаётся снова. Несовместимый challenge и отказ в авторизации возвращаются как HTTP-ответы. Промежуточный ответ закрывается до повтора.

## Прокси и пул

| Настройка | Как открывается соединение |
| --- | --- |
| `new ProxyConfiguration(host, port)` | Для HTTP прокси получает абсолютный URI и `Host`, соответствующий адресу назначения. Для HTTPS сначала выполняется `CONNECT host:port`. |
| `ProxyConfiguration.socks(host, port)` | SOCKS5 согласует TCP-туннель до целевого хоста. DNS-имя разрешает прокси. |
| `withAuthenticator(authenticator)` | HTTP-прокси получает собственную Basic или Digest авторизацию на 407. |
| `withCredentials(username, password)` | HTTP-прокси получает предварительную Basic авторизацию. SOCKS5 использует свой протокол username/password и UTF-8. |

`ProxyConfiguration` неизменяем. Методы настройки возвращают новый экземпляр, а пароль копируется. Настройку передают клиенту через `HTTPClientConfiguration.withProxy(proxy)`. Для Basic на HTTP-прокси и username/password на SOCKS5 пароль передаётся на участке до прокси без собственного шифрования. TLS внутри CONNECT защищает обмен между клиентом и сервером назначения. [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112#section-3.2) · [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)

После успешного ответа `200` на CONNECT следующие байты принадлежат туннелю. Парсер читает ровно до конца заголовков, после чего существующий движок TLS выполняет рукопожатие и проверяет имя и сертификат сервера назначения. Ответ на отклонённый CONNECT читается с обычным HTTP framing. При 407 клиент может открыть новое соединение с прокси и повторить CONNECT, а после исчерпания попыток возвращает ответ вызывающему. [RFC 9110, CONNECT](https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6)

`Proxy-Authorization` применяется в пересылаемом HTTP-запросе и в CONNECT. Внутри TLS-туннеля его нет. `Authorization` сервера назначения не добавляется к CONNECT. У запроса, который HTTP-прокси пересылает без шифрования, прокси может прочитать обычные заголовки запроса. Cookies из 407 не попадают в хранилище сервера назначения.

SOCKS5 поддерживает режим без пароля и согласование имени пользователя и пароля. Адрес назначения передаётся прокси как имя, IPv4 или IPv6. Переговоры выполняет `ProxyHandler`, поэтому пароль берётся из конфигурации конкретного клиента, а открытый канал остаётся доступен транспорту HTTP и `SSLEngine`. TCP-подключение, переговоры с прокси и TLS используют свои фазы таймаутов. [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928)

Ключ пула включает origin и настройку прокси. Схема origin вместе с типом прокси определяет режим пересылки или туннеля. Пул может переиспользовать уже открытый туннель к тому же назначению. При редиректе маршрут и область авторизации вычисляются заново.

## Пример

```java
import java.io.IOException;
import java.net.URI;

import io.fusionauth.http.client.BasicAuthenticator;
import io.fusionauth.http.client.DigestAuthenticator;
import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.ProxyConfiguration;

class Stage5Example {
  static void request(char[] proxyPassword, char[] originPassword) throws IOException {
    URI origin = URI.create("https://api.example.com");
    var proxy = new ProxyConfiguration("proxy.example.com", 8080)
        .withAuthenticator(new BasicAuthenticator("proxy-user", proxyPassword));
    var config = new HTTPClientConfiguration()
        .withProxy(proxy)
        .withAuthenticator(origin, new DigestAuthenticator("app-user", originPassword));

    try (var client = new HTTPClient(config);
         var response = client.get(origin.resolve("/status").toString())) {
      System.out.println(response.statusCode());
    }
  }
}
```

Для SOCKS5 используйте `ProxyConfiguration.socks("proxy.example.com", 1080)`. Вызов `withCredentials(user, password)` выбирает аутентификацию этого протокола.

## Проверки

Unit-тесты проверяют разбор нескольких challenge, кавычек и запятых, кодировки Basic, эталонный расчёт Digest, конкурентный `nc`, `stale`, хеш сжатого тела и защиту от повторной отправки одноразового потока. Тесты прокси проверяют формат строки запроса, ключ маршрута и границу между заголовками CONNECT и байтами туннеля.

Интеграционные тесты используют встроенный `HTTPServer` и локальные прокси на `ServerSocket`. Они проверяют правильные и неверные пароли Basic и Digest, область действия авторизации после редиректа, absolute-form и 407 для HTTP-прокси, CONNECT и HTTPS до встроенного сервера, SOCKS5 с паролем и без него, удалённое разрешение имени, таймаут и освобождение соединения после отказа.

На Microsoft JDK 21.0.13.0.2 прошли **19 тестов этапа 5** и **все 130 клиентских тестов**. Те же 19 тестов прошли при прямом запуске TestNG на module path. Пример из этого файла скомпилирован с JDK 21. Все 15 новых Java-файлов прошли IntelliJ Formatter с двухпробельной схемой. Логи находятся в `build/stage5-tests.log`, `build/stage5-client.log`, `build/stage5-module.log` и `build/stage5-format.log`.

Для серверных проверок использованы копии исходников из `git archive 817d491`. В копии с реализацией обновлён пакет клиента. Серверный набор запускался аргументом `'-Dtest=*,!Stage*'` после включения групп `performance` и `timeouts` во временном POM. `FormDataTest` и `MultipartTest` запущены из Git, включая проверки, помеченные локальными `@Ignore` в рабочем дереве. До изменений прошли 2 619 из 2 634 серверных проверок.

С финальной реализацией прошли 2 618 из 2 634 серверных проверок. Из 16 падений 14 связаны с `SocketException`, ещё два — с двоеточием в имени файла лога `MultipartStreamTest`. Пятнадцать случаев совпали с полным контрольным прогоном. Оставшийся `MultipartTest.post_server_configuration_fileTooBig[https]` воспроизвёл ту же ошибку сокета при отдельном запуске на контрольном коммите. Полные отчёты сохранены в `build/stage5-baseline-full.xml` и `build/stage5-server-final.xml`, контрольный повтор — в `build/stage5-baseline-retry.log`.

Все 19 новых тестов также прошли при прямом запуске TestNG на module path. Пример из этого файла скомпилирован на JDK 21. Для изменённых клиентских исходников и документации проверены пробелы через `git diff --check`.
