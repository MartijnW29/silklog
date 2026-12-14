# SilkLog voor Linux

SilkLog vangt trage poortscans uit je firewall-log en onthoudt ze 100 dagen, met een vast geheugen.
Op Linux draait het als systemd-dienst; met `--firewall` krijgt het nieuwe verbindingen via NFLOG rechtstreeks van de firewall.

## Inhoud

| Bestand | Wat |
|---|---|
| `silklog` | het programma (zelf bouwen, zie hieronder) |
| `silklog.service` | systemd-dienst: `journalctl -k -f` via stdin naar `silklog watch - /var/lib/silklog` |
| `install.sh` | installeert binary, dienst en (met `--firewall`) een NFLOG-regel |
| `uninstall.sh` | verwijdert alles en vraagt of de gegevens weg mogen |

## Downloaden

Download `SilkLog-1.0.0-linux-x86_64.tar.gz` bij de release en pak hem uit:

```sh
tar xzf SilkLog-1.0.0-linux-x86_64.tar.gz
cd SilkLog-1.0.0-linux-x86_64
```

De binary is statisch gelinkt (musl) en draait op elke 64-bit Linux, zonder extra pakketten.

Zelf bouwen kan ook, op Linux met Rust (`cd rust && cargo build --release`) of vanaf
elke computer met Docker:

```sh
docker run --rm -v "$PWD/rust:/src" -w /src -e CARGO_TARGET_DIR=/src/target-linux   rust:1-alpine sh -c "apk add musl-dev && cargo build --release"
```

## Installeren

```sh
sudo ./install.sh              # dienst installeren en starten
sudo ./install.sh --firewall   # idem, plus een NFLOG-regel voor nieuwe inkomende SYN's (aanrader)
```

`--firewall` maakt een eigen nftables-tabel `inet silklog` (of, zonder nft, een iptables/ip6tables-regel
bovenaan INPUT). De regel wordt bij elke start van de dienst gezet en bij stoppen weggehaald; je eigen
firewall blijft ongemoeid. Met `--firewall` leest SilkLog de pakketten zelf via NFLOG (netlink,
groep 7455) in plaats van via de kernel-log: zonder limiet, in batches, getest met 743.866 SYN's
zonder verlies. Daarvoor krijgt de dienst alleen het recht CAP_NET_ADMIN.
Zonder `--firewall` leest SilkLog de kernel-log en laat het script zien welke LOG-regel je zelf
kunt zetten; die route is trager (de voorbeeldregel logt hooguit 50 per seconde).
SilkLog ziet alleen wat de firewall doorgeeft: zonder regel blijft het stil.

## Gebruik

- Dashboard: <http://127.0.0.1:7455/> (alleen vanaf deze computer)
- Stand: `sudo silklog status`
- Alarmen live: `journalctl -u silklog -f`
- Gegevens: `/var/lib/silklog` (geheugen, `alarmen.log`, `dashboard.html`, Obsidian-vault)

## Afscherming

De dienst draait als tijdelijke gebruiker (`DynamicUser`) met alleen leesrecht op de journal
(groep `systemd-journal`), schrijft alleen in `/var/lib/silklog` en mag alleen via localhost
netwerken (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, enz.). Stopt de invoer, dan start
systemd de dienst na 5 seconden opnieuw.

## Zonder systemd

```sh
journalctl -k -f -o short-iso-precise | silklog watch - /var/lib/silklog --web 127.0.0.1:7455
# of met rsyslog:
silklog watch /var/log/kern.log /var/lib/silklog --web 127.0.0.1:7455
```

## Verwijderen

```sh
sudo ./uninstall.sh                # vraagt of /var/lib/silklog weg mag
sudo ./uninstall.sh --data-weg     # zonder vragen, gegevens weg
sudo ./uninstall.sh --data-houden  # zonder vragen, gegevens bewaren
```

(c) 2026 Martijn Wening. Alle rechten voorbehouden; gebruik alleen met toestemming (zie LICENSE).
