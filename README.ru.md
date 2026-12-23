# vpner

[English](README.md) · [Установка на Keenetic](docs/keenetic.ru.md) · [Настройки и помощь](docs/guide.ru.md)

**С vpner вы выбираете, какие сайты открывать через VPN.** Остальные работают через провайдера. Правила настраиваются один раз на роутере и действуют для всей выбранной сети. Устанавливать приложения на телефон, компьютер или телевизор не нужно.

Для начала [установите vpner на Keenetic с Entware](docs/keenetic.ru.md). Для первой установки подойдёт пакет `vpnerd-cli` со встроенной командой `vpnerctl`. Устройства в домашней сети должны использовать DNS роутера.

## Как открыть сайт через VPN

Для WireGuard и OpenVPN выполните команды ниже в консоли Entware на роутере. Если у вас Xray, [добавьте подключение по ссылке](docs/guide.ru.md#xray) и переходите к шагу 2.

### 1. Выберите подключение

```sh
vpnerctl interface scan
```

Скопируйте имя своего VPN из столбца `ID` и подставляйте его вместо `Wireguard0`. Если в столбце `Tracked` уже стоит `yes`, пропустите команду `add`.

```sh
vpnerctl interface add Wireguard0
vpnerctl interface list
```

У выбранного подключения должен быть статус `UP`.

### 2. Добавьте сайт

> **Kill Switch** при обрыве VPN блокирует прямой доступ к уже известным IP из правил. По умолчанию после добавления первого правила весь внешний IPv6 для выбранной сети блокируется даже при работающем VPN. [Как работает защита](docs/guide.ru.md#kill-switch)

Замените `example.org` на нужный домен без `https://` и пути. Сохраните кавычки.

```sh
vpnerctl unblock add --chain Wireguard0 '*.example.org'
```

Маска `*.example.org` охватывает сам домен и все поддомены. Если VPN нужен только для `video.example.org`, укажите это имя целиком без звёздочки.

### 3. Проверьте результат

```sh
vpnerctl unblock list
vpnerctl route status
```

Проверьте, что в списке есть ваш домен, а в статусе видны `route: split` и `kill switch: enabled`. Откройте сайт с телефона или компьютера в домашней сети. [Как проверить внешний IP](docs/guide.ru.md#help)

Чтобы **удалить правило**, выполните `vpnerctl unblock del '*.example.org'` с той же маской.

## Другие задачи

- [Добавить исключение для поддомена (`exclude`)](docs/guide.ru.md#exclude)
- [Направить весь интернет-трафик через VPN](docs/guide.ru.md#route-all)
- [Настроить UDP для Xray](docs/guide.ru.md#udp)
- [Проверить, почему правило не сработало](docs/guide.ru.md#help)
- [Обновить vpner](docs/keenetic.ru.md#update) · [Собрать из исходников](docs/development.ru.md)
