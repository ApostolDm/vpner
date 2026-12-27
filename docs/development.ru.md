# Сборка vpner

[Главная](../README.ru.md) · [Установка на Keenetic](keenetic.ru.md) · [English](development.md)

Запускайте команды на компьютере из корня проекта. Понадобится Go 1.25.4 или новее. Для совместимости с готовым пакетом выберите исходники той же версии.

## Пакеты для Entware

Для полной сборки понадобятся Go и [UPX](https://github.com/upx/upx/releases). Укажите архитектуру Go и имя архитектуры из `opkg print-architecture`. Скрипт сохраняет другие сборки в `build/`. Он заменяет только одноимённые пакеты и собранные файлы службы в корне проекта.

Локальная сборка использует установленный на компьютере UPX. Чтобы повторить сборку релиза, сверьте вывод `upx --version` с [версией в GitHub Actions](../.github/actions/setup-upx/action.yml).

```sh
ARCH_LIST="arm64:aarch64-3.10_kn" ./make.sh
```

В `build/` появятся четыре [варианта IPK](keenetic.ru.md#1-выберите-один-пакет). Без установленного UPX скрипт собирает два обычных пакета. Чтобы выбрать конкретные варианты, задайте `IPK_VARIANTS`. Если явно запросить сжатие без UPX, сборка остановится.

```sh
IPK_VARIANTS="plain cli" ARCH_LIST="mipsle:mipsel-3.4" ./make.sh
IPK_VARIANTS="cli-upx" UPX_ARGS=-3 ARCH_LIST="arm64:aarch64-3.10_kn" ./make.sh
```

Все варианты устанавливают пакет `vpnerd`, [шаблон настроек](../vpner.yaml) и обработчики Keenetic. Команды `vpnerhookcli` и встроенная `vpnerctl` используют один исполняемый файл службы. Выбранный вариант хранится в `/opt/etc/vpner/ipk-variant`.

## vpnerctl

Отдельный клиент нужен только для пакетов `plain` и `upx`, если вы хотите управлять vpner с роутера. Выберите файл из того же [релиза](https://github.com/ApostolDm/vpner/releases).

| Entware | Отдельный клиент | GOARCH |
| --- | --- | --- |
| `mipsel-3.4` | `vpnerctl-linux-mipsle` | `mipsle` |
| `mips-3.4` | `vpnerctl-linux-mips` | `mips` |
| `aarch64-3.10` или `aarch64-3.10_kn` | `vpnerctl-linux-arm64` | `arm64` |

Для самостоятельной сборки, например под `mipsel-3.4`, выполните на компьютере команду.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -trimpath -tags grpcnotrace -ldflags="-s -w" -o vpnerctl ./cmd/vpnerctl
```

Скопируйте клиент на роутер под именем `/tmp/vpnerctl`. Для установки в Entware выполните следующие команды только с пакетом без клиента.

```sh
cp /tmp/vpnerctl /opt/bin/vpnerctl.new
chmod 755 /opt/bin/vpnerctl.new
mv -f /opt/bin/vpnerctl.new /opt/bin/vpnerctl
vpnerctl --version
```

## Проверки

```sh
go build ./...
go test -race ./...
go vet ./...
```

Для сетевых тестов нужен Docker. Скрипт [test-guard.sh](../scripts/test-guard.sh) проверяет Kill Switch и наборы IP в изолированном контейнере. Во втором контейнере скрипт запускает службу, меняет правила через CLI и проверяет восстановление маршрута после перезапуска. Оба контейнера работают без внешней сети.

```sh
./scripts/test-guard.sh
```

Скрипт также проверяет, что при ошибке записи файла правил служба сохраняет работающий маршрут. Для проверки реальной передачи данных через VLESS укажите путь к исполняемому файлу Xray для Linux под архитектуру Docker. Скрипт запускает клиент, сервер и эхо-службу внутри контейнера. Он проверяет TCP до и после обновления профиля и перезапуска службы.

```sh
VPNER_TEST_XRAY=/path/to/linux/xray ./scripts/test-guard.sh
```

Команда ниже измеряет поиск по правилам, обслуживание наборов IP, работу кэша DNS, загрузку интерфейсов, обработку журналов и поиск дубликатов Xray. Для замеров работы с `ipset` запустите `VPNER_BENCH=1 ./scripts/test-guard.sh`.

```sh
go test -run '^$' -bench 'Benchmark(MatchDomain|Maintenance|AnswerCache|ResolveTrackedInterfaces|StreamFragments|CheckDuplicate)' -benchmem \
  ./internal/firewall ./internal/resolver ./internal/netif ./internal/logx ./internal/proxy
```

## Обновление gRPC

Для воспроизведения текущих файлов установите в `PATH` версии `protoc 29.3`, `protoc-gen-go 1.36.11` и `protoc-gen-go-grpc 1.5.1`. После изменения схем выполните команду из корня проекта.

```sh
go run ./tools/regenerate-proto
```

Укажите `option go_package` в новых схемах. Если генератор завершится с ошибкой, прежние файлы сохранятся. После удаления схемы проверьте, остались ли ненужные файлы в `internal/grpc/`, и удалите их вручную.
