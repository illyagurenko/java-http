# Работа с java-http

## Среда и команды

- Локальная среда проекта — Windows 11 и PowerShell. Выполняйте команды из корня репозитория `D:\different test project\java-http`. Пути с пробелами заключайте в кавычки. Для запуска `.cmd` или `.bat` по пути из переменной используйте оператор PowerShell `&`.
- Передавайте `rg` каталоги отдельными аргументами. Bash-форма `/{io,util,security}` вызывает в PowerShell `ParserError: MissingArgument`. Рабочий пример: `rg -n 'public ' src/main/java/io/fusionauth/http/io src/main/java/io/fusionauth/http/util src/main/java/io/fusionauth/http/security`.
- Используйте JDK 21, как в CI. Системная команда `java` может указывать на другой JDK. Проверяйте версию JDK и Java home в выводе Maven `-version`.
- Для локального запуска на этой машине используйте встроенный Maven IntelliJ IDEA. Системного `mvn` в `PATH` может не быть. Отдельная установка Maven для приведённых команд не нужна.

Выполните этот блок в каждой новой сессии PowerShell. При переносе проекта измените пути к JDK и IDEA на установленные на новой машине.

```powershell
Set-Location -LiteralPath 'D:\different test project\java-http'
$env:JAVA_HOME = 'C:\Users\illya\.jdks\ms-21.0.13.0.2'
$javaHttpIdea = 'D:\IntelliJ IDEA 2026.2.4'
$javaHttpMaven = Join-Path $javaHttpIdea 'plugins\maven-plugin\lib\maven3\bin\mvn.cmd'
$javaHttpMavenArgs = @('-o', "-Dmaven.repo.local=$env:USERPROFILE\.m2\repository", '-Dsurefire.useManifestOnlyJar=false')
& $javaHttpMaven -version
```

`-o` использует локальный кэш Maven. Если в нём отсутствуют зависимости и доступ к сети разрешён, выполните `$javaHttpMavenArgs = $javaHttpMavenArgs | Where-Object { $_ -ne '-o' }` и повторите команду. Если среда агента подставляет `C:\.m2\repository` или неверный профиль, укажите проверенный локальный кэш явно через `-Dmaven.repo.local=C:\Users\illya\.m2\repository`. Параметр `surefire.useManifestOnlyJar=false` устраняет проблему с manifest classpath Surefire, когда проект и кэш Maven находятся на разных дисках.

```powershell
# Скомпилировать проект локально без запуска тестов
& $javaHttpMaven @javaHttpMavenArgs compile

# Собрать JAR без запуска тестов с доступом к Maven Central
$javaHttpOnlineArgs = $javaHttpMavenArgs | Where-Object { $_ -ne '-o' }
& $javaHttpMaven @javaHttpOnlineArgs '-DskipTests' package

# Запустить весь стандартный набор Maven TestNG
& $javaHttpMaven @javaHttpMavenArgs test

# Запустить один тестовый класс
& $javaHttpMaven @javaHttpMavenArgs '-Dtest=CoreTest' test

# Запустить один тестовый метод
& $javaHttpMaven @javaHttpMavenArgs '-Dtest=CoreTest#badPreambleButReset' test
```

Локальный кэш поддерживает `compile` и `test`. Первая попытка `package` с `-o` завершилась ошибкой `PluginResolutionException`: в кэше нет зависимостей `maven-jar-plugin:3.5.0`. Для упаковки JAR сначала требуется доступ к Maven Central.

Стандартный набор Maven исключает группы `performance` и `timeouts` согласно `pom.xml`. Для полного прогона со всеми группами используйте `sb test` из корня на Linux с JDK 21 и настроенным Savant Build 2.2.0. Установку JDK и Savant смотрите в `.github/workflows/test.yml`. Команда CI для стандартного прогона — `sb clean int --excludePerformance --excludeTimeouts`.

Отчёты Maven находятся в `build/surefire-reports/`, отчёты Savant — в `build/test-reports/`. При разборе падения сначала прочитайте исключение в отчёте. В проверенном прогоне на Windows были ошибки закрытия сокетов и недопустимый символ `:` в имени файла лога. `SecurityToolsTest.securityContextMangling` также требует сетевого доступа к `https://fusionauth.io`. Проверяйте связь с платформой или сетью по конкретной ошибке.

Для запуска из IDEA используйте сохранённую конфигурацию `Java HTTP TestNG` на JDK 21. Для прямого запуска TestNG нужны `@argfile`, параметры `--add-exports` из конфигурации и слушатель `io.fusionauth.http.BaseTest$TestListener`, который инициализирует тестовый логгер. Временная конфигурация `<default>` может не унаследовать эти параметры. Прямой запуск включает длительные тесты, в том числе `ChunkedTest.performanceChunked` с 15 000 запросов на каждый протокол.

Если IDEA снова выбирает временный `<default>` с пустыми `<listeners />`, восстановите параметры и в существующих временных запусках из `.idea/workspace.xml`. Изменение шаблона TestNG действует на создаваемые конфигурации. В сохранённой конфигурации и шаблоне явно закреплены JDK 21, `ARGS_FILE`, корень проекта и слушатель. Экспорты `sun.security.x509` и `sun.security.util` заданы для `io.fusionauth.http,ALL-UNNAMED`, чтобы поддержать модульный запуск и classpath. При вставке элементов в XML сохраняйте четырёхпробельный отступ дочерних элементов `configuration`.

Слушатель `BaseTest$TestListener` включает аргументы `@DataProvider` в имя файла лога. Для новых параметризованных тестов передавайте числовые индексы или имена без специальных символов, а URL, HTTP-сообщения и управляющие символы храните внутри таблицы случаев. Иначе на Windows возникает `InvalidPathException`.

Если Maven завершает `testCompile` с `Fatal error compiling` и путём к JAR в локальном кэше при запуске в ограниченной среде агента, повторите ту же команду с разрешением на запуск вне песочницы. Например, для первого этапа используйте `& $javaHttpMaven @javaHttpMavenArgs '-Dtest=Stage1ClientUnitTest,Stage1ClientIntegrationTest' test`.

## Сохранение готового кода и результатов тестов

- Добавляйте новую функциональность новым кодом. Готовую реализацию и существующие тесты не изменяйте без прямого указания пользователя. Переиспользуйте готовые классы через их существующие интерфейсы.
- Весь новый Java-код размещайте в пакете `io.fusionauth.http.client` или его подпакетах. Исходники размещайте в `src/main/java/io/fusionauth/http/client/`, новые тесты — в соответствующем пакете под `src/test/java/io/fusionauth/http/client/`.
- Для каждого этапа из `docs/client-plan.md` размещайте его новые внутренние классы в `src/main/java/io/fusionauth/http/client/internal/stageN/` и пакете `io.fusionauth.http.client.internal.stageN`, где `N` — номер этапа. Публичный API клиента размещайте в `io.fusionauth.http.client`, чтобы его импорты оставались стабильными. Внутренние пакеты не экспортируйте через `module-info.java`.
- Для каждого этапа из `docs/client-plan.md` создавайте отдельную папку тестов `src/test/java/io/fusionauth/http/client/stageN/` и пакет `io.fusionauth.http.client.stageN`, где `N` — номер этапа. Помещайте туда unit-тесты, интеграционные тесты и фикстуры этого этапа.
- Исходный результат полного прогона `Java HTTP TestNG` на Windows 11 с JDK 21 в IDEA — **7 001 тест прошёл, 14 упали из 7 015**. Пользователь связывает падения с недопустимым в Windows символом `:` в именах файлов. Эта ошибка подтверждена в отчёте Maven для отдельных тестов. Для остальных падений сверяйте исключения с отчётом конкретного прогона.
- После добавления нового кода запускайте старые тесты в той же конфигурации, чтобы сравнить результаты. Все ранее проходившие тесты должны по-прежнему проходить. Для ранее падавших тестов сверяйте названия и причины падений. Любое новое падение старого теста проверяйте как возможную регрессию. Сохраняйте существующие проверки и ожидаемые результаты тестов.
- После того как все тесты выполнены, закоммить на гитхаб все изменения

## Стиль и форматирование

В Maven, Savant и CI проекта нет настроенной проверки Checkstyle. Сохраняйте стиль соседнего кода, включая отступы, импорты и переносы строк. Ограничивайте форматирование изменёнными участками.

```powershell
# Проверить пробелы в незакоммиченных изменениях кода
git diff --check HEAD -- src

# Проверить формат конкретного файла без записи изменений
& (Join-Path $javaHttpIdea 'bin\format.bat') -dry -allowDefaults -charset UTF-8 'src\main\java\io\fusionauth\http\HTTPMethod.java'
```

В команде форматтера подставляйте изменённый файл. При отсутствии проектной схемы `-allowDefaults` разрешает использовать настройки IDEA по умолчанию. Сверяйте результат со стилем соседнего кода перед применением форматирования. [Документация форматтера IntelliJ IDEA](https://www.jetbrains.com/help/idea/command-line-formatter.html)

В среде агента запуск `format.bat` завершился `AccessDeniedException` на файле `.lock` профиля IntelliJ IDEA. При такой ошибке запустите проверку из обычного PowerShell после закрытия IDEA либо проверьте изменённые строки в открытой IDE. В выводе пакетного скрипта проверяйте наличие `Start Failed` даже при нулевом коде выхода. Проверка `git diff --check` при этом доступна отдельно.

Для проверки без закрытия IDEA можно запустить форматтер с временным профилем внутри `build`. Укажите отдельные `idea.config.path`, `idea.system.path`, `idea.plugins.path` и `idea.log.path` в файле, путь к которому задан через `IDEA_PROPERTIES`. Для `IDEA_VM_OPTIONS` используйте путь с обратными слешами, полученный через `Join-Path`: прямые слеши в этом пути приводят к `FINDSTR: Cannot open D:idea.vmoptions`. Временную схему Java с двухпробельным отступом передавайте через `-settings $javaHttpScheme`.

## Переиспользование HTTP-кода

- Перед изменением протокольной логики найдите существующую реализацию в `src/main/java/io/fusionauth/http/`, включая пакеты `server`, `util` и `io`.
- Переиспользуйте общие `HTTPMethod`, `HTTPValues`, `Cookie`, `HTTPTools`, модели `server.HTTPRequest` и `server.HTTPResponse` и потоки для chunked encoding и multipart, когда их контракт подходит задаче. Если переиспользование требует изменить готовую серверную реализацию, сначала согласуйте изменение с пользователем.
- Не создавайте параллельные перечисления, таблицы констант или парсеры для уже реализованных частей HTTP.

## Документация API

- Добавляйте или обновляйте Javadoc для новых и изменённых публичных API. Описывайте контракт, параметры, результат и исключения через `@param`, `@return` и `@throws`, где применимо. Для потоков и соединений явно указывайте, кто отвечает за их закрытие.
- Добавляйте минимальный пример использования новых публичных возможностей в Javadoc (`{@snippet}` или `<pre>{@code ...}</pre>`) или в подходящий раздел `docs/`. Пример должен использовать реальные имена классов и методов. Обновляйте его при изменении API и проверяйте его на JDK 21.

## Уточнения для агента

- При падении `CoreTest.performance` с `expected [1] but found [2]` проверьте лог на `Closing connection` и `writingSlow`/`readingSlow`. Для этого теста с короткими последовательными ответами отключены пороги скорости через `withMinimumReadThroughput(-1)` и `withMinimumWriteThroughput(-1)`, чтобы закрытие по скорости не влияло на проверку keep-alive. Расчёт скорости сервера находится в `src/main/java/io/fusionauth/http/server/io/Throughput.java`.

- При переносе лицензионного заголовка в новый Java-файл копируйте только комментарий до `*/`. В файлах клиента первой строкой после него уже идёт `package`; второй `package` приводит к ошибке javac `class, interface, enum, or record expected`.
- Для подсчёта принятых TCP-соединений используйте `ThreadSafeCountingInstrumenter#getAcceptedConnections()`. У `CountingInstrumenter` такого метода нет.
- `getClosedConnections()` не учитывает обычное закрытие сокета клиентом. В нагрузочном тесте закройте клиент при ещё работающем слушателе и дождитесь `ThreadSafeCountingInstrumenter#getWorkers() == 0`. Для точной проверки EOF используйте loopback-фикстуру.
- В PowerShell используйте фильтр `rg -g '*Instrumenter.java' src/main/java/io/fusionauth/http/server`. Путь с `*` в позиционном аргументе передаётся в `rg` буквально и вызывает ошибку Windows 123.
- Для временных исходников Java в Windows PowerShell используйте `[IO.File]::WriteAllText($path, $source)` с абсолютным путём. `Set-Content -Encoding utf8` в Windows PowerShell 5.1 добавляет BOM, из-за которого javac выдаёт `illegal character: '\ufeff'`.
- Перед переносом клиентского кода во временную копию для серверного прогона выполните `& $javaHttpMaven @javaHttpMavenArgs compile` из корня. После последовательных правок одного адаптера проверьте его целиком, если javac сообщает `variable ... is already defined` или `method ... is already defined`.
- Описание сборки Savant находится в `build.savant`. Для shell-команд в образе Mandrel JDK 21 задавайте `docker run --rm --entrypoint /bin/bash quay.io/quarkus/ubi9-quarkus-mandrel-builder-image:jdk-21 -lc '<команда>'`. Его стандартная точка входа отклоняет `-lc` как неизвестный аргумент. JDK в этом образе находится в `$JAVA_HOME` (`/opt/mandrel`), поэтому поиск в `/usr/lib/jvm` заканчивается ошибкой.
- При холодном кэше последовательные Linux-прогоны Savant и Maven могут занимать больше десяти минут. Ошибка `Earlier suites did not finish in time for the isolated benchmark` относится к скрипту ожидания. Проверяйте статус отдельных прогонов по итоговой строке отчёта, а замер JFR запускайте после завершения фоновых нагрузочных тестов.
- При переносе серверной фикстуры между тестовыми этапами проверяйте её методы через `rg -n 'static ' src/test/java/io/fusionauth/http/client/stage6/Stage6Fixture.java`. У `Stage6Fixture` нет метода `reply` из этапа 5. Для короткого ответа задайте `setContentLength(...)` и запишите байты в `getOutputStream()`.

Каждый раз, когда Codex ошибается в команде сборки, пути или стиле кода, проверьте исправление и обновите `AGENTS.md` в той же задаче. Добавьте конкретный симптом и рабочую команду, путь или правило, которое предотвратит повторение. Если правило уже есть, уточните существующую запись. Для защиты можно показать эти изменения в истории `AGENTS.md`.
