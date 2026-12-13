# SilkLog: trage scans tóch vangen

**Stand: 13-12-2026, nacht.** Onderzoek + werkend prototype (`fwmem/`) + benchmark + Docker-lab. Het product heet SilkLog (vroeger fwmem/Olifant); `fwmem/` is de naam van de Python-map en `fwmem.exe` van de oude Rust-binary.

## TL;DR

- **Je vermoeden klopt.** Bekende detectors onthouden maar heel kort: Zeek ±5 minuten, xt_psd (iptables) 3 seconden tussen pakketjes, Snort sfPortscan 60–600 s. Daarna is alles weg. Een scan met 1 poort per 5 minuten (`nmap -T0`) valt daar tussendoor. In de benchmark missen beide baselines **8 van de 9** trage of verspreide scans.
- **Het idee werkt, maar met een aanpassing.** Obsidian is de *weergave* (de mindmap), niet het geheugen zelf. Het geheugen is een vaste tabel met per bron een **vingerafdruk van ±230 bytes**: bitmaps die onthouden wélke poorten en hosts een IP heeft geraakt, 1 à 2 weken lang. Alleen alerts worden Obsidian-notities. Zo blijft het licht en snel, en de vault klein.
- **Resultaat prototype:** 9/9 scenario's gevonden (ook 1 probe per 6 uur, botnets, IPv6-rotatie), 0 valse alerts op ~283k ruis-events (bij 4× zoveel ruis: 43, waarvan 1 met ernst hoog; de rest is gemarkeerd als bekende internetscanner), en hij **overleeft een spoof-flood** waar een gewone LRU-buffer de trage scanner kwijtraakt.
- **Geheugen in twee lagen:** een hete tabel met volledige vingerafdrukken (217 B per bron) plus een **koude laag van 15 B per bron** voor alles wat eruit valt. Standaard is dat 100k heet (≈21 MB) + 1M koud (14 MB). Dat is >1 miljoen bronnen in ±35 MB, 2 weken lang.

## 1. Hoe de "buffer" van een firewall/IDS nu werkt

| Systeem | Wat onthoudt het | Hoe lang | Drempel (standaard) | Daarna |
|---|---|---|---|---|
| **Zeek** `misc/scan` (SumStats) | per bron: unieke poorten / unieke hosts | epoch van **5 min** | 15 poorten / 25 hosts | epoch eindigt → state weg |
| **iptables xt_psd** | per bron: gewogen poortsom (poort <1024 = 3, anders 1) | reset als gat > **3 s** | gewicht 21 | entry overschreven (kleine hashtabel) |
| **Snort sfPortscan** | per bron/doel tellers | 60 / 90 / 600 s (low/medium/high) | afhankelijk van sense_level | memcap, oudste eruit |
| **Suricata** | geen eigen portscan-module; `threshold`/`detection_filter` op regels | `seconds N` per regel | per regel | teller verloopt |
| **nftables meters / `recent` / `hashlimit`** | per IP een teller of tijdstempel in een set met `timeout` | wat jij instelt (vaak 60 s) | wat jij instelt | timeout → weg; set vol → nieuwe entries geweigerd |

*Geverifieerd in de broncode en documentatie (13-12):* Zeek `scan.zeek` (v5.0.0): `addr_scan_interval = port_scan_interval = 5min`, `addr_scan_threshold = 25`, `port_scan_threshold = 15` ([docs](https://docs.zeek.org/en/v4.0.9/scripts/policy/misc/scan.zeek.html)). Let op: het script staat niet meer in Zeek `master`, dus nieuwe Zeek-versies hebben standaard helemaal geen scan-detectie meer. xt_psd: `SCAN_DELAY_THRESHOLD 300` (honderdsten = 3 s), gewicht poort ≤1024 = 3 en anders 1, drempel 7×3 = 21 ([man](https://manpages.ubuntu.com/manpages/focal/man8/xtables-addons.8.html)). Snort sfPortscan "low": statisch venster van 60 s ([README](https://www.snort.org/document/readme-sfportscan)). Suricata en nftables: uit vakkennis.

**Waarom zo kort?** Geheugen per bron is in die systemen een `set` of lijst van poorten. Bij miljoenen bron-IP's (internet-achtergrondruis) loopt dat vol. Daarom kiezen ze voor een kort venster: dat is goedkoop, maar het vergeet.

**Gevolg:** elke scan die langzamer is dan het venster valt erdoorheen. Hetzelfde geldt voor scans over veel bron-IP's (botnet, /24, IPv6), want die tellen per IP.

## 2. Het ontwerp (SilkLog)

```
logs (nftables / iptables LOG / tcpdump / JSON / later eBPF)
        │  parse: (tijd, bron, doel, poort, proto, drop|accept)
        ▼
┌───────────────────── geheugen met vaste grootte ─────────────────────┐
│ bron-tier    per IP:      poort-bitmap 2×512 bits (huidige+vorige week)│
│                           host-bitmap 256 bits, vervallende hitscore   │
│ prefix-tier  per /24 & /64: idem + bitmap van leden-IP's               │
│ doel-tier    per eigen host: exacte poort-bitmap per dag + baseline    │
│ ruisleerder  welke poorten "iedereen" probeert (23, 22, 445…)          │
│ koude laag   14 B/bron: vingerafdruk + 64-bit poortmap van uitgezette  │
│              entries; komt terug zodra het IP weer opduikt             │
└──────────────────────────────────────────────────────────────────────┘
        │ alleen bij alert
        ▼
Obsidian-vault: bronnen/ ── netwerken/ ── poorten/ ── doelen/  (wikilinks → graph view)
snapshot naar schijf: geheugen overleeft herstart
```

Kernkeuzes, met de reden erbij:

1. **Bitmap in plaats van lijst.** Een poort wordt met een geheime sleutel gehasht naar 1 van 512 bits. Het aantal unieke poorten volgt uit het aantal enen (*linear counting*). Dat kost vast 64 bytes per generatie, of het nu om 3 of 3000 poorten gaat. De sleutel voorkomt dat een aanvaller botsingen kan uitrekenen.
2. **Twee generaties (week nu + vorige week).** Het geheugen beslaat altijd 1–2 weken en groeit niet. Een scan van 20 poorten over 5 dagen wordt nog gezien. Wie 3 weken stil is, begint opnieuw. Venster instelbaar via `Config.window`.
3. **Alleen geweigerde/mislukte pogingen tellen** (het idee van Threshold Random Walk). Normaal verkeer naar open poorten is geen bewijs.
4. **Bij volle tabel gaat de minst verdachte eruit, niet de oudste.** Steekproef van 16 entries, laagste score eruit (zoals Redis' LFU). Een aanvaller die de tabel vult met miljoenen gespoofte IP's met elk 1 pakketje, drukt alleen zijn eigen rommel eruit. Getest: met LRU raakt de trage scanner kwijt, met score blijft hij.
5. **Aggregatie-tiers voor verspreide scans:** /24 (IPv4) en /64 (IPv6) vangen botnets binnen één netwerk en IPv6-adresrotatie. De doel-tier vangt "60 willekeurige IP's die elk 2 poorten proberen" door per eigen host te kijken hoeveel *verschillende* poorten er vandaag geprobeerd zijn ten opzichte van de vorige dagen.
6. **Ruisleerder:** poorten met meer dan 0,1% van alle probes (geleerd, vervalt met halfwaardetijd 2 dagen) (23, 22, 445, 3389…) tellen niet mee in de aggregatie-tiers. Zonder deze filter gaven cloud-/24's 514 valse alerts, met de filter nog 2.
7. **Obsidian alleen voor alerts.** Een vault met een miljoen notities is onbruikbaar. Notities per alert, gelinkt aan `poort-N`, `netwerk` en `doel`, geven precies de mindmap die je zocht: welke scanners delen poorten, welke netwerken horen bij elkaar.
8. **Koude laag.** Ontdekt tijdens het testen: bij veel ruis raakt de hete tabel vol, en een trage scanner heeft in het begin weinig bewijs, dus die werd tussen twee probes weggegooid (S4 gemist). Nu wordt elke verwijderde entry samengevouwen tot 64 bits en bewaard. Komt het IP terug, dan gaat de oude poortmap weer mee. Een zwakkere entry mag een sterkere, nog verse entry niet overschrijven, dus een spoof-flood kan de koude laag ook niet leegvegen.
9. **Campagnes in de vault.** Bronnen waarvan de geprobeerde poortsets voor ≥50% overlappen (Jaccard), worden gekoppeld aan één `campagnes/campagne-NNN`-notitie. In de Graph view zie je dan per actor een cluster. Getest: de decoy-aanval (1 echte + 5 nep-IP's) komt eruit als één campagne met 6 leden.

## 3. Resultaten tot nu toe

Synthetische benchmark (`python -m fwmem.sim`, 8 dagen virtuele tijd, ~283k ruis-events van internet-achtergrondruis en 200 legitieme clients), seeds 7 en 11 met hetzelfde beeld:

| Scenario | Zeek-achtig (5 min) | psd-achtig (3 s) | **SilkLog** (tijd tot alert) |
|---|---|---|---|
| S1 snelle scan 1000 poorten | ✅ | ✅ | ✅ 0 min |
| S2 `nmap -T0`, 1 poort / 5 min | ❌ | ❌ | ✅ 45 min |
| S3 1 poort / uur | ❌ | ❌ | ✅ 9 uur |
| S4 1 poort / 6 uur (5 dagen) | ❌ | ❌ | ✅ 54 uur |
| S5 trage sweep: 1 poort over 16 hosts | ❌ | ❌ | ✅ 4,5 uur |
| S6 verspreid over een /24 (25 IP's × 4 poorten) | ❌ | ❌ | ✅ ~9 uur |
| S7 botnet (60 willekeurige IP's × 2 poorten) | ❌ | ❌ | ✅ ~5 uur (doel-tier) |
| S8 IPv6: elke probe een nieuw adres in een /64 | ❌ | ❌ | ✅ 70 min |
| S9 decoys (`nmap -D`, echt + 5 nep) | ❌ | ❌ | ✅ 9 min (maar alle 6 IP's gemarkeerd, zie 4) |
| Valse alerts | 0 | 0 | 0 (de 4 doel-alerts uit eerdere metingen bleken terecht, zie "Nachtronde 2" onderaan) |
| Spoof-flood (300k IP's, tabel 5k) tijdens T0-scan | n.v.t. | n.v.t. | ✅ (zonder koude laag alleen met score-eviction; LRU faalt dan) |

**Gevoeligheid** (`python -m fwmem.sweep`, uitvoer in `sweep.md`):

| Ruis | Instelling | Gevonden | Valse alerts |
|---|---|---|---|
| 0,5 ev/s | poortdrempel 6 | 9/9 | 24 |
| 0,5 ev/s | poortdrempel 8–15 | 9/9 | 6 (oude prefix-instelling) |
| 2,0 ev/s | oude standaard (ruisaandeel 1%, prefixdrempel 15) | 8/9 (S4 gemist) | 451, waarvan 334 prefix |
| 2,0 ev/s | ruisaandeel 0,1%, prefixdrempel 25, **met koude laag** | **9/9** | 34, waarvan 29 "sweep" door IP's die steeds terugkomen uit ruis-/24's (in werkelijkheid ook scanners) |
| 2,0 ev/s | idem, hete tabel maar 20k + koude laag | 9/9 | 18 |
| 2,0 ev/s | **definitief**: + ernst, + `long_days=100`, gecorrigeerde evaluatie | **9/9** | 43, waarvan **1 met ernst hoog** (rest: sweeps op ruispoorten, gemarkeerd als "laag") |
| 2,0 ev/s | + geheime drempel 8–10 per bron | **9/9** | 44, waarvan 3 met ernst hoog |

Les: de aggregatie-tiers moeten ruispoorten streng wegfilteren, en zonder koude laag hangt het vangen van de traagste scans af van de tabelgrootte.

Snelheid: Python-prototype ±10.000–11.000 events/s (baselines ±300k/s, maar die doen veel minder). Het knelpunt is de keyed hash (blake2b) die 3× per event draait. In C/Rust met SipHash of xxh3 moet 1–5 M events/s per core haalbaar zijn. Een firewall-log is zelden meer dan 10k/s.

**Echt Docker-lab** (`lab/`): nmap `-T4` (1000 poorten), `-T1` (20 poorten, 15 s ertussen), `-T0` (14 poorten, 5 min ertussen), decoys (`-D`) en een verspreide scan tegen een eigen container, tcpdump als sensor, SilkLog live erop. Uitkomst: `-T4` direct, `-T1` na 2¼ min, `-T0` na 45 min, een decoy-scan als één campagne van 4 IP's, een verspreide scan (6 IP's × 5 poorten, eigen /24) via de prefix-tier na ~8 min, en een IPv6-scan (4 adressen in één /64 × 8 poorten) na 3,4 min. Baselines: 0 alerts op de laatste twee. Beide baselines missen T1 en T0. Details in [lab/RESULTAAT.md](lab/RESULTAAT.md).

Unit-tests (`tests/test_basic.py`, 6/6 groen): de parsers (tcpdump, iptables/nftables LOG, JSON), dat het geheugen een herstart overleeft (ook de koude laag), dat het na 2 vensters vergeet, dat herhaling op 1 poort geen alert geeft, en de vault-export.

## 4. Randgevallen en aanvalskant

| # | Randgeval / aanval | Effect op per-IP-buffer | SilkLog nu | Vervolg |
|---|---|---|---|---|
| 1 | Trage scan (T0, uren of dagen) | ontglipt | ✅ gevangen tot ±2 weken | venster per omgeving tunen |
| 2 | Nog trager dan 2 weken (1 probe/dag) | ontglipt | ✅ opgelost met `long_days=100` (nu standaard): tot 100 dagen stilte per bron | daarboven: `long_days` hoger zetten, kost niets extra in geheugen |
| 3 | Verspreid over /24 of cloud-range | per IP onder drempel | ✅ prefix-tier | /16-tier voor grote clouds |
| 4 | Botnet over het hele internet | per IP 1–2 poorten | ✅ doel-tier (zegt wélke host, niet wie) | koppeling via gedeelde poortsets (campagne-clustering staat erin voor bronnen die zelf alerten; nog niet voor bronnen met 1–2 poorten) |
| 5 | IPv6-adresrotatie | elke probe "nieuw" | ✅ /64-tier | ook /56 en /48 |
| 6 | Decoys (`nmap -D`) | echte bron verstopt | ⚠️ alle decoys worden ook gemarkeerd, maar ✅ samen als 1 campagne in de vault | TTL/IP-ID-consistentie per bron, en TCP-handshake: decoys maken nooit een verbinding af |
| 7 | Idle/zombie-scan | je ziet de zombie | ⚠️ zombie gemarkeerd | documenteren; IP-ID-patroon |
| 8 | Spoof-flood om het geheugen te wissen | LRU vergeet | ✅ score-eviction | ook rate-limit per /24 op inserts |
| 9 | Hash-botsingen uitrekenen | collision attack | ✅ geheime sleutel (blake2b) | sleutel per herstart bewaren in snapshot (gebeurt al) |
| 10 | CGNAT: honderden gebruikers op 1 IP | valse alert | ⚠️ 1 besmette gebruiker = IP gemarkeerd | alleen labelen, niet automatisch blokken |
| 11 | Legitieme scanners (Shodan, Censys, eigen Nessus) | ruis | ✅ `Config(labels=(("cidr", "naam"),))`: alert blijft zichtbaar, met label en ernst laag (`test_threshold_jitter_and_labels`) | lijst van Shodan/Censys-ranges periodiek laden |
| 12 | Backscatter van DDoS (SYN-ACK/RST naar jou) | lijkt op scan | ✅ sensor telt alleen SYN zonder ACK | ook bij nftables-logs: alleen `ct state new` + SYN loggen |
| 13 | Retransmissies, P2P/BitTorrent | dubbele of rare poorten | ✅ retransmit = zelfde bit; P2P ⚠️ | P2P-poortbereik leren |
| 14 | Scanner probeert alleen populaire poorten vanuit een /24 | ruisleerder filtert ze in de prefix-tier | ⚠️ prefix-tier ziet dat niet; bron-tier wel | bewuste afweging |
| 15 | UDP-scans | | ✅ eigen poortruimte (`udp/53` ≠ `tcp/53`) | ICMP port-unreachable meenemen |
| 16 | Klokscheefheid/logvertraging | | ✅ negatieve dt wordt genegeerd | |
| 17 | Herstart van de sensor | alles kwijt | ✅ snapshot + restore (getest) | periodiek, atomisch wegschrijven |
| 18 | Obsidian loopt vast bij veel notities | | ✅ alleen alerts, max 500 per export | archiefmappen per maand |
| 19 | Firewall logt niet alles (rate-limit op LOG) | gaten | ✅ opgelost in de logconfig (zie "Logconfig" hieronder): limiet per bron, niet globaal | eBPF-sensor in fase 3 |
| 21 | Hete tabel loopt vol (veel ruis); trage scanner heeft in het begin te weinig bewijs | entry weg vóór de 2e probe | ✅ koude laag (14 B/bron) | grootte koude laag afstemmen op unieke bronnen per 2 weken |
| 20 | Aanvaller kent jouw drempel (10 poorten in 2 weken) | | ✅ deels: geheime drempel per bron (8, 9 of 10 poorten, keyed hash, `threshold_jitter=2`). Wie de standaard kent, weet niet waar zijn eigen bron alarm geeft. | 7 poorten per 2 weken blijft eronder; dat is de prijs van weinig valse alerts |

**Aanvalskant (voor het testen, alleen eigen lab):** wat werkt tegen een per-IP-buffer met kort venster: (1) timing trager dan het venster, (2) spreiden over IP's (decoys, botnet, IPv6), (3) het geheugen laten overlopen met gespoofte bronnen, (4) idle-scan via een zombie. SilkLog dekt 1–3. Voor 4 en voor "net onder de drempel blijven" bestaat geen volledige oplossing. Die kun je alleen duurder maken voor de aanvaller.

## 5. Plan van aanpak: bouwen en testen

**Fase 0: prototype (klaar, vannacht).** `fwmem/engine.py`, `sim.py`, `io.py`, tests, lab, demo-vault.

**Fase 1: echte logs (½ dag).**
- Sensor koppelen aan een echte bron: nftables-regel `log prefix "fwmem " group 1` (NFLOG) of syslog-bestand. Op de mini-pc kan dat via een Docker-container met `network_mode: host` die de kernel-log of NFLOG leest.
- Een week laten meedraaien in "alleen labelen"-modus: alerts en vault, geen blokkades.
- Meten: alerts per dag, top-poorten, hoeveel bekende scanners (Shodan/Censys) en vals-positieven.

**Fase 2: drempels en tiers tunen (1–2 dagen).**
- Met de echte week-data: `port_threshold`, `prefix_port_threshold`, `common_share` en `dst_sigma` kiezen (sweep-script in de stijl van `sim.py`).
- /16-tier en TTL-consistentie toevoegen voor decoys.
- Allowlist-labels voor bekende onderzoeksscanners.

**Fase 3: snel maken (2–3 dagen).**
- Kern naar Rust (of Go): vaste arrays in plaats van Python-objecten, xxh3 of SipHash met sleutel. Doel: >1M events/s en 230 B per entry.
- Optie: eBPF/XDP-teller voor de bron-tier, zodat het al in de kernel gebeurt (pakketten hoeven niet eerst naar een log).

**Fase 4: terugkoppelen naar de firewall.**
- Alert → nftables-set `fwmem_block` met timeout (bijv. 24 u), alleen voor bron-tier-alerts en nooit voor allowlist of CGNAT-vermoeden.
- Obsidian: Dataview-queries in `00 Overzicht.md` (top-poorten, netwerken met de meeste scanners).

**Testmatrix (elke fase opnieuw):** `python -m fwmem.sim` (9 scenario's + flood), unit-tests, en het Docker-lab met `-T0/-T1/-T4`, decoys (`-D`) en een IPv6-variant. Een fase is klaar bij: alle scenario's gevangen, ≤1 vals alert per dag op echte data, en geheugen binnen het budget.

## 6. Open vragen voor jou

1. Welke log moet als eerste aangesloten worden: de mini-pc, je router, of iets anders?
2. Alleen alerts en vault, of na fase 2 ook automatisch blokkeren?
3. Venster van 2 weken goed, of wil je de "1 probe per dag"-variant (randgeval 2) ook vangen?

## Bestanden

- `fwmem/engine.py`: detector (tiers, bitmaps, eviction, snapshot)
- `fwmem/io.py`: parsers, live-follow, Obsidian-export
- `fwmem/sim.py`: benchmark met baselines en scenario's → `results.json`
- `tests/test_basic.py`: unit-tests
- `lab/`: Docker-lab (alleen intern netwerk) en de resultaten
- `demo-vault/`: open deze map in Obsidian en bekijk de Graph view
- `research/`: bronnenonderzoek via FreeLLMAPI (wordt aangevuld zolang de free limits het toelaten)

## Bronnen

- Jung, Paxson e.a. (2004), *Fast Portscan Detection Using Sequential Hypothesis Testing* (TRW): een scanner is na 4–5 pogingen te herkennen door mislukte en geslaagde verbindingen af te wegen. Basis voor "alleen geweigerde probes tellen". https://www.icir.org/vern/papers/portscan-oak04.pdf
- Dabbagh e.a. (2011), *Slow Port Scanning Detection*: het verkeer per interval volgen om trage scans te vangen. https://kassemfawaz.com/assets/papers/ias-2011.pdf
- Venkataraman, Song e.a. (2004), *New Streaming Algorithms for Fast Detection of Superspreaders*: bronnen met veel unieke bestemmingen vinden in vast geheugen. Onderbouwt de bitmap/sketch-aanpak. https://dawnsong.io/papers/superspreader.pdf
- Tang e.a. (INFOCOM 2020), *SpreadSketch*: inverteerbare sketch voor netwerkbrede superspreaders. Kandidaat voor de Rust-versie als de koude laag te grof blijkt. http://adslab.cse.cuhk.edu.hk/pubs/infocom20spreadsketch.pdf
- Singh (2009), *Distributed Port Scanning Detection*: over verspreide scans (onze prefix- en doel-tier). https://scholarworks.sjsu.edu/cgi/viewcontent.cgi?article=1141&context=etd_projects
- Whang e.a. (1990), *linear counting*: de schatter van het aantal unieke poorten uit een bitmap.
- Zeek `scan.zeek` v5.0.0, xtables-addons `xt_psd`, Snort README.sfportscan: zie §1.

## Nachtronde 2 (13-12, ~02:30): verbeteringen

- **Ernst per alert.** Een bron die alleen ruispoorten raakt (geleerd: >0,1% van alle probes) krijgt `severity: laag` en staat in de vault in een aparte lijst. Zo verdrinken echte alerts niet in Mirai-achtig internetlawaai. S5 (trage RDP-sweep op 3389) komt nu als "laag" binnen. Dat klopt: zo'n sweep is van buitenaf niet van ruis te onderscheiden.
- **Koude laag preciezer.** Naast de 64-bits gevouwen poortkaart wordt nu ook het exacte aantal poorten bewaard (1 byte, 15 B per bron in plaats van 14). Bij terugkeer geldt: oud aantal + nieuwe poorten − mogelijke overlap. Gemeten bij een scanner op precies drempel+1: 16% gemist (eerst), 6% (nu), en **0/300 gemist met 2 probes extra**. Een trage scanner kan daardoor hooguit 1–2 probes later gevangen worden, maar wordt niet gemist.
- Snapshotformaat is nu `FWM2`. Een oude snapshot wordt geweigerd met de melding om hem opnieuw op te bouwen uit de logs.
- Parser leest nu ook `tcpdump -i any`-regels (met interface en richting).
- **Gemeten met de definitieve code (seed 7):** bij normale ruis (0,5 ev/s) 9/9 gevangen met **0 valse alerts**. Bij zware ruis (2,0 ev/s) 9/9 gevangen met 43 valse alerts, waarvan **1 met ernst hoog**. Voorheen waren alle ~34–42 hoog. De 4 "valse" doel-alerts uit eerdere runs bleken terecht: ze vielen op hosts die die dag echt gescand werden (S1–S9), maar de evaluatie keek alleen naar bron-IP's. Dat is gerepareerd in `sim.py`. Ruwe uitvoer: `results.json` (0,5) en `results_2.0.json`, `sim_2.0.txt`.
- **Lange-termijngeheugen (randgeval #2, scans trager dan 2 weken), nu standaard aan: `long_days = 100`.** Bij het roteren van een generatie worden de vergeten poorten in de 64-bits kaart gevouwen (met exact aantal) in plaats van weggegooid. Pas na 100 dagen stilte vergeet een bron echt. De koude opslag bewaart ook 100 dagen. Kosten: 0 extra bytes in het geheugen (de velden bestonden al), 19 B extra per entry in de snapshot (nu 236 B). Getest:
  - 1 probe per 16 dagen (12 poorten): klassiek gemist, met `long_days` gevangen (`test_long_term_memory`).
  - 1 probe per 40 dagen bij `long_days=30`: wordt correct vergeten.
  - 40 dagen pure ruis: ernst-hoog gaat van 2 (klassiek) naar 1, plus 1 extra "laag". Geen merkbare toename van valse alerts.
  - Benchmark: 9/9, timing gelijk aan de klassieke modus (10 runs; af en toe 1 probe later door een hash-botsing, dat gebeurt in beide modi).
  - Klassiek gedrag terug: `Config(long_days=0)`.
- **Snapshot-fouten gerepareerd:** de koude info van hete entries, de ledenbitmap van de prefix-tier en de skip-grootte van een koude laag met ander formaat gingen verloren of klopten niet. Nu getest in `test_snapshot_keeps_long_and_prefix_state`. Testsuite: 9 tests, 20× herhaald zonder fouten.
- **Geheime drempel per bron + labels** (randgevallen #20 en #11). Gemeten: normale ruis 9/9, **0 valse alerts**, sneller (S3 8 uur, S4 42 uur in plaats van 9 en 54). Zware ruis 9/9, 44 valse alerts, waarvan 3 met ernst hoog (was 1). Wil je dat terug: `threshold_jitter=0`. Testsuite: 10 tests, 20× herhaald zonder fouten.

## Logconfig (randgeval #19)

Een **globale** LOG-limiet (bijv. `limit rate 10/second`) is gevaarlijk: één flood vult de limiet en de logregels van de trage scanner vallen weg. Dat is precies wat de aanvaller wil. Begrens daarom **per bron**. Een trage scanner (1 probe per minuten of uren) komt nooit aan een limiet van 30 per minuut, dus al zijn bewijs blijft bewaard. Een flood wordt per bron afgekapt. Log alleen nieuwe SYN's die gedropt worden, want alleen die tellen als bewijs.

Schets voor nftables. **Nog niet getest:** controleren met `nft -c -f` in fase 1.

```
table inet fwmem {
  set log4 { type ipv4_addr; size 65536; flags dynamic,timeout; timeout 2m; }
  set log6 { type ipv6_addr; size 65536; flags dynamic,timeout; timeout 2m; }
  chain input {
    type filter hook input priority 10; policy accept;
    # alleen nieuwe, niet-toegestane SYN's (zet deze keten na je accept-regels)
    tcp flags & (syn|ack) == syn ct state new update @log4 { ip saddr limit rate 30/minute burst 60 packets } log prefix "fwmem " level info
    tcp flags & (syn|ack) == syn ct state new update @log6 { ip6 saddr limit rate 30/minute burst 60 packets } log prefix "fwmem " level info
  }
}
```

Let op:
- Een vol `log4`-set (meer dan 65k bronnen binnen 2 minuten) betekent dat nieuwe bronnen niet gelogd worden. Dat is dezelfde flood-aanval op de logger. Een set met `timeout` ruimt zichzelf op; maak hem ruim (256k kost een paar MB).
- De logregels (`fwmem ` + `SRC= DST= DPT= PROTO=`) leest `fwmem/io.py` al (netfilter-LOG-parser).
- IPv6: bij rotatie binnen een /64 krijgt elk adres zijn eigen limiet. Dat is prima: de prefix-tier telt ze daarna samen.
- **Parser-gat gerepareerd:** netfilter-LOG-regels kregen altijd de huidige tijd, waardoor `replay` van oude logs alle probes op één moment zette (een trage scan zag eruit als een snelle). Nu wordt de tijd uit de regel zelf gelezen: syslog (`Dec 13 03:10:01`, met jaarwisseling) en ISO/journald (`2026-12-13T03:10:01+00:00`). De lab-aanname "poort 80 = open" bij tcpdump is nu de instelbare `OPEN_PORTS`. Getest in `test_log_timestamps`, 11 tests groen.

## Rust-versie (13-12)

`rust/`, geen externe crates. Draaien: `cargo run --release -- [dagen] [ruis/s] [flood]`. SilkLog, Zeek-achtig (5 min, 15 poorten) en psd-achtig (3 s, gewicht 21) draaien alle drie in Rust, op één kern, op dezelfde 9–26 miljoen events. De events: 21 dagen achtergrondruis, een flood van gespoofte bronnen en 8 scanscenario's.

| | events/s (1 kern) | piekgeheugen (9 M events, flood 2 M) | piekgeheugen (26 M events, flood 8 M) |
|---|---|---|---|
| Zeek-achtig | 2,4–2,6 M | 162 MB | 646 MB |
| psd-achtig | 2,0 M | 53 MB | 211 MB |
| **SilkLog** | **3,2–3,3 M** | **64 MB** | **67 MB (vast plafond)** |

Detectie: SilkLog 8 van de 8, de baselines 1 van de 8 (alleen de snelle scan). Valse alerts bij alle drie: 0. Gevangen door SilkLog, ook vlak na een flood:
- nmap -T0: 35–45 min
- 1 probe per uur: 7–9 uur
- 1 probe per 6 uur: 42–54 uur
- verspreid over een /24: 12 uur
- IPv6-rotatie: 48 min
- 6 poorten, 18 dagen stilte, 6 poorten: na de tweede reeks
- 1 poort per dag: na 8–11 dagen

Wat hem snel maakt:
1. **Portier:** een IP dat maar één poort probeert, krijgt een slot van 8 bytes in plaats van een volle entry van ~250 bytes. Pas bij een tweede, andere poort, of als het in de koude laag bekend is, wordt het een volle entry. Een flood van gespoofte bronnen raakt de hoofdtabel daardoor niet. Prijs: onder een flood kan de eerste poort van een nieuw IP verloren gaan (maximaal 1 poort).
2. **Compacte scorelijst:** bij verdringen worden 16 opeenvolgende scores gelezen (3 cachelijnen) in plaats van 16 willekeurige entries.
3. De poort→bit-koppeling is een geheime permutatie, zodat een aanvaller geen botsingen kan maken. De hashtabel gebruikt SipHash met een geheime sleutel, net als de baselines.

Zeek en psd groeien mee met het aantal bronnen; SilkLog niet. Bij 4× meer flood werd Zeek 4× groter, SilkLog bleef ~65 MB.

Nog niet in Rust: doel-tier, snapshot, vault-export, labels. Voor die onderdelen doet de Python-versie het werk; de Rust-kern is de hot path.

### Vergelijking met wat een bedrijf echt binnenkrijgt

| Bron | Getal | SilkLog-belasting (1 kern, 3,3 M/s) |
|---|---|---|
| Internet-achtergrondscans per IP-adres (Akamai, *Scanning the Scanners*, IMC 2019) | ~3.000 pakketten per dag, 95e percentiel ~5.000 | heel /24 van een bedrijf (256 IP's): ~9 per seconde → 0,0003% |
| Typische MKB-firewall FortiGate 100F (datasheet) | max. 56.000 nieuwe TCP-sessies per seconde | 1,7% van één kern, ook als elke sessie een scanpoging zou zijn |
| Zelfde firewall, pakketten | 15 miljoen pakketten per seconde (64-byte, lijnsnelheid) | ~5 kernen. Bij die snelheid kan de firewall zelf al niet meer loggen; daar hoort een eBPF/XDP-sensor bij (fase 3). |
| Zeek per kern (Zeek-community, sizing) | ~220–250 Mbit/s verkeer per kern | Zeek analyseert al het verkeer; SilkLog ziet alleen geweigerde SYN's, dus een veel kleinere stroom |

Conclusie: voor een gewoon bedrijf (een paar IP-adressen tot een /24 en een firewall van de 100F-klasse) is SilkLog op één kern ruim 50 keer te snel voor het slechtste geval van de firewall. In het normale geval is de marge miljoenen keren.

## Bewaren bij herstart, Obsidian-export en dashboard (13-12)

Commando's (`rust/target/release/fwmem.exe`):
- `bench [dagen] [rate] [flood]`: vergelijking met Zeek en psd (zoals hierboven).
- `demo MAP`: synthetische workload. Bevat een herstarttest: halverwege opslaan, laden en verder draaien geeft **identieke** alerts als zonder herstart. Schrijft `state.fwr`, `vault/` en `dashboard.html`.
- `replay LOG MAP`: tcpdump-SYN- of netfilter-regels (SRC=/DST=/DPT=). Laadt `MAP/state.fwr` als die bestaat en slaat hem daarna weer op, dus het geheugen loopt door over herstarts heen. Getest: lablog in twee helften (met herstart ertussen) = ongesplitst, met 5 van 5 sleutels. `FWMEM_SEED` alleen voor reproduceerbare tests.

Snapshot (`persist.rs`, formaat FWR1):
- Inhoud: de hele toestand, inclusief geheime sleutel en permutatie.
- Wegschrijven gaat atomisch (tmp, dan rename).
- Opslaan en laden kost elk minder dan 0,1 s.

Vault (`vault.rs`):
- `Overzicht.md`
- `bronnen/<ip>.md`: ernst, poorten, eerst gezien, alarm en links naar poort- en netwerknotities
- `netwerken/net-<prefix>.md`
- `poorten/poort-N.md`

Dashboard: één los HTML-bestand met
- tegels
- tijdlijn (eerste poging tot alarm)
- graaf bron ↔ netwerk ↔ poort
- opslagtabel
- alarmtabel

### Opslag per aantal pogingen

Het geheugen van SilkLog is een vast plafond. Het groeit niet mee met het aantal pogingen.

| Pogingen | SilkLog RAM | SilkLog snapshot | Ruwe logs (200 B/regel) | Rekentijd SilkLog (1 kern, 3,2 M/s) | Tijd tot zoveel pogingen bij een bedrijf (/24, ~9/s) |
|---|---|---|---|---|---|
| 1 miljoen (10^6) | ≤ 65 MB | 27–61 MB | 200 MB | 0,3 s | 31 uur |
| 1 miljard (10^9) | ≤ 65 MB | 27–61 MB | 200 GB | 5 min | 3,5 jaar |
| 1 biljoen (10^12) | ≤ 65 MB | 27–61 MB | 200 TB | 3,6 dagen | 3.500 jaar |
| 1 triljoen (10^18) | ≤ 65 MB | 27–61 MB | 200 EB | ~10.000 jaar | 3,5 miljard jaar |

- **Snapshot.** Een vaste basis van ~26 MB (koude laag 15 MB, doorkeeper 10 MB, ruisleerder 0,5 MB) plus de gebruikte tabelplekken. Gemeten: 26,7 MB (lab) en 57,7 MB (volle demo). Het maximum is ~61 MB.
- **Vault.** Groeit alleen met het aantal alarmen: ~0,7 KB tekst per alarm, op schijf ~4 KB per bestand door de clustergrootte.

**13-12: lange-termijngeheugen van 60 naar 100 dagen** (Rust `LONG_DAYS`, Python `long_days`). Een bron wordt pas vergeten na 100 dagen stilte. Geheugen en snapshot blijven even groot: de koude laag bewaart per bron een dagnummer, geen extra data. Bench ongewijzigd: 8/8 scenario's, 0 valse alerts, herstarttest identiek, Python-tests 11/11.
