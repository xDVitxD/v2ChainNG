# v2ChainNG

A modified Android client based on [2dust/v2rayNG](https://github.com/2dust/v2rayNG) (Xray-core) featuring an **unlimited-length Proxy Chain builder**, **HAPP / v2RayTun / INCY link & subscription compatibility**, **Sing-box export**, and **10-language UI localization**.

[Русская версия ниже](#описание-на-русском)

---

## Key Additions over Upstream v2rayNG

| Feature | Description |
| :--- | :--- |
| **Unlimited Proxy Chains** | Build chains of any length (`Entry → Hop 1 → … → Exit`) via Xray `sockopt.dialerProxy`, with Classic and compact **Pro Mode (100+ nodes)**, drag-and-drop reordering, bulk actions, and live JSON preview. |
| **Chain Hardening & Diagnostics** | Automatic `domainStrategy: AsIs` on inner hops (prevents local DNS deadlocks), automatic removal of inner-hop `fragment`/`noise` (preserving Hysteria2 `salamander`/`udphop`), smart `mux` disabling under Vision/Hysteria2/WireGuard, compatibility warnings, and **Hop-by-Hop Ping**. |
| **Per-Hop Failover** | Attach backup profiles to any hop; compiled into Xray `balancers` (`leastPing`) + `observatory`. |
| **Auto-Rebuild & `v2chain://` Sharing** | Linked chain profiles rebuild automatically after subscription updates. Export chains as `v2chain://` links, Xray JSON, or **Sing-box JSON** (`detour`). |
| **HAPP / v2RayTun / INCY Compatibility** | Supports `happ://crypt`–`crypt5` (salted & legacy), `happ://add/`, `happ://routing/`, `v2raytun://crypt/`, `v2raytun://import/`, `incy://add/`, `incy://import/`, embedded `http(s)` links, AES-128-GCM subscription body decryption (`?key=keyNN` + `Encrypt-Tag`), NDJSON/JSON-to-URI extraction, link encrypt/decrypt tool, and per-subscription UA/HWID presets. |
| **Backup & Localization** | Chains, HAPP subscriptions, custom PEM keys, and settings are included in local ZIP and WebDAV backups. Full UI translation in **10 languages**: English, Chinese (Simplified), Hindi, Spanish, Arabic, French, Bengali, Portuguese (BR), Russian, and Indonesian. |

---

## Build from Source

Requirements: **JDK 17**, **Android SDK** (compileSdk 37), and `libv2ray.aar` in `V2rayNG/app/libs/` (from [AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite/releases)).

```bash
cd V2rayNG
./gradlew testPlaystoreDebugUnitTest assemblePlaystoreDebug -PABI_FILTERS=arm64-v8a
```

---

## Описание на русском

**v2ChainNG** — модифицированный Android-клиент на базе [2dust/v2rayNG](https://github.com/2dust/v2rayNG) с расширенным конструктором цепочек прокси, полной совместимостью с форматами подписок/ссылок HAPP, v2RayTun и INCY, экспортом в Sing-box и локализацией на 10 языков.

### Основные возможности
* **Цепочки прокси любой длины** (`Вход → Транзит → … → Выход`) на `sockopt.dialerProxy`, Классический и компактный **Pro-режим (100+ узлов)**, массовые операции, живой предпросмотр JSON и скрываемый баннер режима.
* **Диагностика и отказоустойчивость:** пошаговый **Пинг по хопам**, проверка совместимости протоколов (UDP поверх HTTP, авто-отключение `mux`, очистка `fragment` на внутренних хопах), резервные узлы (**Failover** через `balancers` + `observatory leastPing`) и авто-пересборка цепочек при обновлении подписок.
* **Импорт и экспорт:** обмен цепочками через `v2chain://`, экспорт в **Xray JSON** и **Sing-box JSON** (с `detour`), включение цепочек и настроек HAPP в локальный и WebDAV-бэкап.
* **Поддержка HAPP / v2RayTun / INCY:** расшифровка `happ://crypt`–`crypt5` (salted/legacy) и `v2raytun://crypt/`, распаковка обёрток `happ://add/`, `v2raytun://import/`, `incy://`, AES-128-GCM дешифровка тела подписки (`Encrypt-Tag`), импорт правил `happ://routing/`, шифратор/дешифратор ссылок, пресеты UA/HWID в редакторе подписок и фоновое автообновление.

---

## Credits & License

* Based on [2dust/v2rayNG](https://github.com/2dust/v2rayNG) — licensed under **GNU General Public License v3.0 (GPLv3)** (see `LICENSE`).
* HAPP / v2RayTun / INCY link cryptography and conversion logic ported from [Omegaplexx/hpwnr](https://github.com/Omegaplexx/hpwnr) by **slavrom21 & Omegaplex**.

> **Disclaimer:** Provided as is, without warranty. Intended strictly for interoperability, personal network diagnostics, and working with configurations and subscriptions you are authorized to access. Not affiliated with Happ, v2RayTun, or INCY.
