# Этап 2. Виртуальные потоки и пул соединений

`HTTPClient` теперь запускает сетевой обмен через виртуальные потоки JDK 21. Синхронный API ждёт финальные заголовки. `getAsync()` и `executeAsync()` сразу возвращают `CompletableFuture<HTTPResponse>`. Оба пути используют один код записи запроса и разбора ответа. Тело читается в потоке, который вызывает `bodyAsString()`. После доставки ответа вызывающий отвечает за чтение тела или закрытие ответа. [Виртуальные потоки в Java 21](https://docs.oracle.com/en/java/javase/21/core/virtual-threads.html)

## Пример

```java
import java.time.Duration;

import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;

public class Stage2Example {
  public static void main(String[] args) throws Exception {
    var config = new HTTPClientConfiguration()
        .withMaxConnections(16)
        .withMaxConnectionsPerHost(4)
        .withPoolAcquireTimeout(Duration.ofSeconds(2))
        .withIdleConnectionTimeout(Duration.ofSeconds(10))
        .withWriteTimeout(Duration.ofSeconds(5));

    try (var client = new HTTPClient(config)) {
      var pending = client.getAsync("http://localhost:8080/users");
      try (var response = pending.get()) {
        System.out.println(response.bodyAsString());
      }

      var created = client.post("http://localhost:8080/users")
          .header("Content-Type", "application/json")
          .body("{\"name\":\"John\"}")
          .executeAsync();
      try (var response = created.get()) {
        System.out.println(response.statusCode());
        System.out.println(response.bodyAsString());
      }
    }
  }
}
```

## Когда соединение используется повторно

- Пул учитывает схему, хост и фактический порт. Например, `http://localhost` и `http://localhost:80` попадают в один маршрут. Лимиты включают открываемые, занятые и свободные соединения. Если общий лимит занят, свободное соединение с другим origin можно закрыть, чтобы открыть соединение для нового адреса.
- TCP-соединение обслуживает один запрос одновременно. После корректного конца тела HTTP/1.1 оно доступно следующему запросу. Для ответа без тела оно освобождается сразу после заголовков. Ответ с `Connection: close`, HTTP/1.0, тело до EOF, таймаут, ошибка чтения и закрытие недочитанного ответа приводят к закрытию сокета. [RFC 9112, управление соединениями](https://www.rfc-editor.org/rfc/rfc9112#section-9)
- Если запрос ожидает свободного места слишком долго, клиент возвращает `SocketTimeoutException`. Если таймаут наступает на записи в сокет, клиент закрывает сокет и освобождает место для следующего запроса. Для записи дедлайн применяется к каждой операции не более 16 КиБ, а таймаут чтения ограничивает ожидание очередных данных. Таймаут TCP connect применяется после системного DNS.
- Отмена исходного future прерывает незавершённый запрос и закрывает закреплённый за ним сокет. При прерывании потока, который ждёт синхронный результат, клиент отменяет запрос, восстанавливает флаг прерывания и выбрасывает `InterruptedIOException`. Закрытие клиента отменяет запросы, освобождает занятые и свободные соединения и останавливает исполнитель и таймеры.
- Свободные соединения проверяются при выдаче из пула и периодически в фоне. Если удалённая сторона закрыла свободный сокет без уведомления, ошибка может обнаружиться на следующем запросе. Автоматический повтор такого запроса относится к следующей работе над пограничными случаями.

## Настройки по умолчанию

| Метод | Значение |
| --- | --- |
| `withMaxConnections` | 64 соединения |
| `withMaxConnectionsPerHost` | 8 соединений на origin |
| `withPoolAcquireTimeout` | 30 секунд |
| `withIdleConnectionTimeout` | 15 секунд |
| `withWriteTimeout` | 30 секунд |
| `withConnectTimeout` | 10 секунд |
| `withReadTimeout` | 30 секунд |
| `withMaxBufferedBodyBytes` | 8 МиБ |

## Проверка

Unit- и интеграционные тесты второго этапа находятся в `src/test/java/io/fusionauth/http/client/stage2/`. Тесты проверяют виртуальные потоки в обоих API, повторное использование, лимиты пула, истечение простоя, отмену и прерывание, таймауты чтения и записи, восстановление после ошибки и закрытие клиента. В нагрузочном сценарии 30 запросов прошли через два TCP-соединения. Счётчик сервера репозитория подтвердил, что три последовательных запроса использовали одно соединение.

На Windows 11 и JDK 21 прошли все 70 клиентских тестов, из них 17 относятся ко второму этапу и 53 к первому. Команда из PowerShell после настройки Maven по `AGENTS.md`.

```powershell
& $javaHttpMaven @javaHttpMavenArgs '-Dtest=Stage1ClientUnitTest,Stage1ClientIntegrationTest,Stage2ClientUnitTest,Stage2ClientIntegrationTest' test
```

В полном прогоне исходных серверных классов TestNG, включая `performance` и `timeouts`, прошли 2 618 из 2 634 тестов. Все 16 падений совпали с первым этапом по методам, параметрам и исключениям. Для `FormDataTest` и `MultipartTest` снова использованы исходные копии без локальных `@Ignore`. Отчёт сервера находится в `build/stage2-server-regression/reports/`, отчёт клиентских тестов — в `build/surefire-reports/`.
