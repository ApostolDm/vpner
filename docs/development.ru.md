# Сборка vpner

[Главная](../README.ru.md) · [Установка на Keenetic](keenetic.ru.md) · [English](development.md)

Запускайте команды на компьютере из корня проекта. Понадобится Go 1.25.4 или новее. Для совместимости с готовым пакетом выберите исходники той же версии.

## vpnerctl

Выберите `GOARCH` по результату `opkg print-architecture` на роутере.

| Entware | GOARCH |
| --- | --- |
| `mipsel-3.4` | `mipsle` |
| `mips-3.4` | `mips` |
| `aarch64-3.10` или `aarch64-3.10_kn` | `arm64` |

Пример для `mipsel-3.4` на Linux или macOS.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle go build -o vpnerctl ./cmd/vpnerctl
```

Скопируйте полученный `vpnerctl` на роутер в `/tmp/vpnerctl` и продолжите [установку](keenetic.ru.md#2-установите-файлы-в-entware). Для замены только программы управления скопируйте файл в `/opt/bin/vpnerctl` и задайте права `755`.

## Пакет для Entware

Параметр `ARCH_LIST` содержит архитектуру Go и имя архитектуры Entware через двоеточие. Скрипт пересоздаёт каталог `build/` и заменяет собранные файлы в корне проекта.

```sh
ARCH_LIST="arm64:aarch64-3.10_kn" bash ./make.sh </dev/null
```

Готовый пакет `build/*.ipk` включает службу, [шаблон настроек](../vpner.yaml) и обработчики событий Keenetic. Программа `vpnerctl` собирается отдельно.

## Проверки

```sh
go build ./...
go test ./...
go vet ./...
```

Для сетевых тестов нужен Docker. Скрипт [test-guard.sh](../scripts/test-guard.sh) проверяет Kill Switch и наборы IP в изолированном контейнере.

```sh
./scripts/test-guard.sh
```

Для замеров поиска по правилам и кэша DNS используйте команду ниже. Для замеров работы с `ipset` запустите `VPNER_BENCH=1 ./scripts/test-guard.sh`.

```sh
go test -run '^$' -bench 'Benchmark(MatchDomain|AnswerCache)' -benchmem ./internal/firewall ./internal/resolver
```
