<p align="center"><img src="assets/silklog.svg" width="96" alt="SilkLog-logo"></p>

<h1 align="center">SilkLog</h1>
<p align="center"><b>Een fijne draad door je firewall-log: elke trage poging blijft 100 dagen hangen.</b></p>

![Live dashboard](assets/screenshots/dashboard-live.png)

## Waarom

Wie langzaam scant, één poort per uur of per dag, glipt langs de bekende detectors. Zeek
vergeet een bron na 5 minuten en psd na 3 seconden. SilkLog onthoudt elke bron en elk
netwerk (/24 en /64) **100 dagen**, met een **vast geheugen** dat niet groeit, hoeveel
verkeer er ook langskomt.

| | Zeek | psd | **SilkLog** |
|---|---|---|---|
| Geheugenvenster | 5 min | 3 s | **100 dagen** |
| Gevangen scans in de benchmark (21 dagen, 9,3 M pogingen) | 1 van 8 | 1 van 8 | **8 van 8** |
| Valse alarmen in de benchmark | 0 | 0 | **0** |
| Piekgeheugen in de benchmark | 162 MB | 53 MB | **64 MB, vast** |
| Snelheid (pogingen per seconde) | 2,6 M | 2,1 M | **2,7 M** |

Zeek en psd zijn hier nagebouwd in Rust met hun standaardinstellingen (Zeek: 5 minuten,
psd: 3 seconden), zodat alle drie dezelfde invoer op dezelfde machine verwerken. Het geheugen
van SilkLog staat vast, hoeveel verkeer er ook langskomt. Zelf meten: `silklog bench`.

## Installeren (Windows)

1. Download `SilkLog-1.0.0-windows.zip` bij [Releases](../../releases/latest) en pak hem uit.
2. Dubbelklik **`silklog.exe`** en kies **2 Installeren en starten**.
3. Klik **Ja** in het UAC-venster. Het live dashboard opent vanzelf op `http://127.0.0.1:7455`.

De installer zet de logging van Windows Firewall aan, met een back-up van je oude
instellingen. Hij maakt een geplande taak die bij het opstarten draait, plus snelkoppelingen
en een vermelding in *Apps*. Verwijderen gaat via *Apps* of menukeuze 4 en zet alles terug.
Details staan in de [handleiding](dist/silklog-windows/HANDLEIDING.md).

## Installeren (Linux)

1. Download `SilkLog-1.0.0-linux-x86_64.tar.gz` bij [Releases](../../releases/latest) en pak hem uit.
2. `sudo ./install.sh --firewall`

SilkLog draait dan als systemd-dienst met een eigen nftables-tabel `inet silklog`. Die geeft
elke nieuwe inkomende verbinding via NFLOG (netlink) rechtstreeks aan SilkLog: geen limiet,
geen kernellog ertussen. In een test kwamen 743.866 SYN's (flood, willekeurige bronnen)
zonder één verlies binnen; de motor zelf verwerkt ruim 2 miljoen pogingen per seconde. Als
de dienst stopt, gaat de tabel weer weg. Alarmen zie je met `journalctl -u silklog -f` en in het dashboard op
`http://127.0.0.1:7455`. Verwijderen doe je met `sudo ./uninstall.sh`. Meer staat in
[dist/silklog-linux/LEESMIJ.md](dist/silklog-linux/LEESMIJ.md).

## Commando's

| Commando | Wat |
|---|---|
| `silklog` | menu (ook bij dubbelklikken) |
| `silklog dashboard` | open het dashboard |
| `silklog installeer` / `verwijder` | installeren of bijwerken / verwijderen (Windows) |
| `silklog status [map]` | korte stand |
| `silklog demo [map]` | demo met 21 dagen gesimuleerd verkeer |
| `silklog watch <log\|-> <map> [--web ADRES] [--eenmalig]` | volg een log live (`-` = stdin) |
| `silklog dienst` | zoals de geplande taak |
| `silklog replay <log> [map]` | verwerk een bestaande log in één keer |
| `silklog bench [dagen] [ruis/s] [flood]` | vergelijking met Zeek en psd |

Logformaten: Windows `pfirewall.log`, netfilter/nftables LOG (`kern.log`,
`journalctl -k -f -o short-iso-precise | silklog watch - /var/lib/silklog`) en tcpdump-SYN-regels.

## Wat je krijgt

- **Live dashboard**: alarmen, tijd tot alarm, wie welke poorten scant en het geheugengebruik.
- **`alarmen.log`**: één regel per alarm.
- **Obsidian-vault**: één notitie per bron, netwerk en poort. In de Graph view zie je wie wat scant.
- **Geheugen dat een herstart overleeft**: `state.fwr` wordt atomair opgeslagen. Na een
  herstart is het resultaat identiek aan een run zonder herstart.

## Hoe het werkt

Per bron houdt SilkLog een poortbitmap van 512 bits bij over twee weekgeneraties, met
*linear counting*. Daarnaast is er een koude laag van 1 M slots die 100 dagen onthoudt, een
doorkeeper, een ruisleerder en een prefixlaag voor verspreide scans. De hashsleutels zijn
geheim. Elke poging kost O(1) en het geheugen staat vast. Meer in
[docs/HOE-HET-WERKT.md](docs/HOE-HET-WERKT.md).

## Privacy

Alles blijft op je eigen computer. Het dashboard luistert alleen op `127.0.0.1` en weigert
verzoeken van andere websites (Host-controle tegen DNS-rebinding).

## Bouwen

```
cd rust
cargo build --release
```

Geen externe crates. De exe heeft geen VC++-runtime nodig (`+crt-static`). Icoon en
versie-info worden ingebouwd zonder `rc.exe`.

## Licentie

© 2026 Martijn Wening. Alle rechten voorbehouden. Gebruik, kopiëren of namaken mag alleen
met schriftelijke toestemming. Zie [LICENSE](LICENSE).
