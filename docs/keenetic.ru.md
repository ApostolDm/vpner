# Установка vpner на Keenetic

[К первому правилу](../README.ru.md) · [Настройки и помощь](guide.ru.md) · [English](keenetic.md)

Убедитесь, что на роутере установлен Entware и вы можете подключиться по SSH. Сначала настройте и проверьте VPN в Keenetic или подготовьте ссылку Xray.

## 1. Подберите два файла

Войдите по SSH в **консоль Entware** и узнайте архитектуру роутера.

```sh
opkg print-architecture
```

Откройте [релизы vpner](https://github.com/ApostolDm/vpner/releases). Из одной версии возьмите пакет службы `vpnerd` и программу управления `vpnerctl`. Они распространяются отдельно.

| В выводе opkg | Окончание имени пакета | Программа управления |
| --- | --- | --- |
| `aarch64-3.10` | `_aarch64-3.10.ipk` | `vpnerctl-linux-arm64` |
| `aarch64-3.10_kn` | `_aarch64-3.10_kn.ipk` | `vpnerctl-linux-arm64` |
| `mipsel-3.4` | `_mipsel-3.4.ipk` | [Сборка для mipsle](development.ru.md#vpnerctl) |
| `mips-3.4` | `_mips-3.4.ipk` | [Сборка для mips](development.ru.md#vpnerctl) |

Скопируйте оба файла на роутер под именами `/tmp/vpnerd.ipk` и `/tmp/vpnerctl`.

## 2. Установите файлы в Entware

```sh
opkg update
opkg install /tmp/vpnerd.ipk
cp /tmp/vpnerctl /opt/bin/vpnerctl
chmod 755 /opt/bin/vpnerctl
vpnerctl --version
```

Пакет устанавливает зависимости `xray-core`, `ipset` и `iptables`. Проверьте, что доступна команда `ip`. На роутере с IPv6 для Kill Switch также нужны `ip6tables`, `ip6tables-save` и `ip6tables-restore`.

Настройки хранятся в `/opt/etc/vpner/vpner.yaml`. В [стандартном файле](../vpner.yaml) выбрана сеть `br0`. Если устройства подключены к другой сети, укажите её интерфейс в `network.lan-interfaces`.

## 3. Передайте DNS роутера в Entware

Откройте **командную строку Keenetic** (Web CLI). Если DNS уже обслуживает другая программа в Entware, сначала освободите порт 53.

> Последняя команда перезагрузит роутер. На время перезагрузки интернет и SSH будут недоступны.

```text
opkg dns-override
system configuration save
reboot
```

## 4. Проверьте запуск

После перезагрузки вернитесь по SSH в **консоль Entware**.

```sh
/opt/etc/init.d/S95vpnerd start
vpnerctl status
```

Сообщение `vpnerd already running` означает, что служба запустилась автоматически. Дождитесь строки `DNS: running :53`. Убедитесь, что устройства получают адрес роутера как DNS-сервер.

Теперь [добавьте первый сайт](../README.ru.md) или [подключите Xray](guide.ru.md#xray). Если служба не запускается, откройте [диагностику](guide.ru.md#help).

<a name="update"></a>

## Как обновить vpner

Проверьте доступную версию командой `vpnerctl update`. Для обновления службы и программы управления выполните в Entware эти команды.

```sh
vpnerctl update --apply --cli
vpnerctl status
vpnerctl route status
```

Перед установкой vpner сохраняет копию настроек. Служба перезапустится. Если в релизе нет `vpnerctl` для вашей архитектуры, обновите его [вручную](development.ru.md#vpnerctl).

Обновление сохраняет рабочий конфиг. Если в нём отсутствует `network.kill-switch`, [защита при обрыве VPN](guide.ru.md#kill-switch) выключена.
