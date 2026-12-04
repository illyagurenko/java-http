# Этап 1. Ядро HTTP/1.1

Добавлен синхронный клиент для обычных `http://` URL. Он поддерживает GET, POST, PUT, DELETE, PATCH, HEAD и OPTIONS. При каждом запросе клиент открывает отдельное TCP-соединение. Ответ доступен сразу после получения финального статуса и заголовков. Чтение тела или закрытие ответа освобождает соединение. Закрытие клиента освобождает все оставшиеся соединения.

## Пример

```java
import java.time.Duration;

import io.fusionauth.http.client.HTTPClient;
import io.fusionauth.http.client.HTTPClientConfiguration;
import io.fusionauth.http.client.HTTPResponse;

public class Stage1Example {
  public static void main(String[] args) throws Exception {
    var config = new HTTPClientConfiguration()
        .withConnectTimeout(Duration.ofSeconds(5))
        .withReadTimeout(Duration.ofSeconds(15));

    try (var client = new HTTPClient(config);
         HTTPResponse response = client.post("http://localhost:8080/users")
             .header("Content-Type", "application/json")
             .body("{\"name\":\"John\"}")
             .execute()) {
      System.out.println(response.statusCode());
      System.out.println(response.bodyAsString());
    }
  }
}
```

Для GET можно вызвать `client.get(url)`. Заголовок читается через `response.header("Content-Type")`, а все значения одноимённых полей доступны через `response.headers()`. Для 4xx и 5xx клиент возвращает обычный ответ, из которого можно прочитать статус и тело.

## Что добавлено

- `HTTPClient` выполняет запрос и отслеживает открытые соединения. `HTTPClientConfiguration` задаёт таймаут TCP connect, таймаут ожидания данных и предел буферизации ответа. Клиент копирует настройки при создании. Значения по умолчанию — 10 секунд, 30 секунд и 8 МиБ соответственно. Таймаут подключения начинает действовать после системного разрешения имени.
- `HTTPRequestBuilder` принимает дополнительные заголовки и тело как строку UTF-8 или массив байтов. Массив копируется. Клиент формирует `Host`, `Connection` и границы тела. Путь и query передаются с сохранением экранирования.
- `HTTPResponse` предоставляет финальный статус, URI и неизменяемые заголовки. `bodyAsString()` читает тело однократно, учитывает `charset` из `Content-Type` и использует UTF-8 по умолчанию. Если нужно только проверить статус или заголовки, достаточно закрыть ответ.
- Парсер пропускает промежуточные 1xx, обрабатывает HEAD, 204 и 304 без чтения тела и поддерживает три способа определить конец ответа. Это `Content-Length`, chunked framing и закрытие соединения сервером. Для фиксированной длины использован общий `FixedLengthInputStream` с проверкой на преждевременный EOF. Клиентский декодер чанков проверяет терминатор и ограничивает размер метаданных, поскольку существующий декодер сообщает об усечении как об обычном EOF и не предоставляет такого ограничения. Серверный код для этого не менялся.
- Тесты первого этапа находятся в `src/test/java/io/fusionauth/http/client/stage1/`. Отдельные папки `stageN` для следующих этапов закреплены в `AGENTS.md`.

HTTPS, асинхронный API, пул, редиректы, cookies, сжатие, публичный потоковый API, multipart, аутентификация и прокси входят в следующие этапы.

## Проверка

Набор первого этапа включает unit-тесты валидации и интеграционные тесты на двух типах локального сервера. Сервер репозитория принимает все семь методов и проверяет query и тело. Управляемый TCP-сервер проверяет формат запросов, IPv6, промежуточные ответы, разные способы передачи тела, таймауты, усечение и закрытие соединений.

Запуск первого этапа из PowerShell после настройки Maven по `AGENTS.md`.

```powershell
& $javaHttpMaven @javaHttpMavenArgs '-Dtest=Stage1ClientUnitTest,Stage1ClientIntegrationTest' test
```

На Windows 11 и Microsoft JDK 21.0.13.0.2 все 53 теста этапа прошли.

Пример выше скомпилирован на JDK 21 как внешнее приложение с `--module-path build/classes --add-modules io.fusionauth.http`. Javadoc клиентского пакета прошёл проверку `-Xdoclint:all`.

Исходные серверные тесты запущены напрямую через TestNG с `BaseTest$TestListener`, включая группы `performance` и `timeouts`. Для `FormDataTest` и `MultipartTest` использованы копии из исходного коммита, потому что в рабочей копии эти классы уже помечены `@Ignore`. Рабочие файлы тестов сохранены. Этот запуск выполнил 2 634 теста, из которых 2 618 прошли и 16 упали. Число тестов в отчёте командной строки отличается от исторического прогона IDEA, указанного в `AGENTS.md`.

Все 16 падений воспроизвелись при отдельной проверке трёх затронутых классов на сервере из исходного коммита. Совпали методы, параметры и сообщения исключений. В `FormDataTest` и `MultipartTest` было 14 `SocketException`, ещё два сценария в `MultipartStreamTest.bad_boundaryParameter` упали из-за символа `:` в имени файла лога на Windows.

Локальные отчёты находятся в `build/surefire-reports/`, `build/stage1-server-regression/reports/` и `build/stage1-head-control/reports/`.
