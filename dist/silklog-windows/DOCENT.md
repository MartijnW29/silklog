# SilkLog: zelf testen (voor docenten)

SilkLog is een klein programma van Martijn Wening dat poortscans zoekt in firewall-logs en daarbij
pogingen **100 dagen** onthoudt in een vast geheugen van ongeveer 64 MB. De vraag die je hiermee zelf kunt
nagaan: **mist een detectievenster van 5 minuten een scan die over uren of dagen is uitgesmeerd, en vangt
een lang geheugen die wel?**

## Toestemming en veiligheid (eerst lezen)

- **Gebruik alleen met toestemming van Martijn Wening** (zie LICENSE). Toestemming om te testen:
  `[ ] Martijn Wening geeft [naam docent] toestemming om SilkLog te testen. Datum: ________  Handtekening/akkoord: ________`
- **Scan alleen je eigen apparaten.** Poortscans op andermans computers of netwerk kunnen verboden zijn.
  Het schoolnetwerk is alleen toegestaan met uitdrukkelijke toestemming van de school.
- Niveau 1 en 3 doen niets op een netwerk. Niveau 2 scant alleen je eigen laptop vanaf je eigen tweede apparaat.

## Niveau 1: zonder installatie (2 minuten)

Pak de zip uit en gebruik `silklog.exe` uit die map. Er wordt niets geinstalleerd en niets op het netwerk gedaan.

**Optie A, menu:** dubbelklik `silklog.exe` en kies **3 (Demo)**. Dat speelt 21 dagen gesimuleerd verkeer af
(ongeveer 9 miljoen logregels, duurt ongeveer 10 seconden) en schrijft het resultaat naar de map `uitvoer`
naast de plek waar je het programma start. Het eindigt met een herstarttest en een regel als
`8 van 8 scans gevangen`.

**Optie B, eigen getallen:** open PowerShell in de map en typ:

```
.\silklog.exe bench [dagen] [ruis-per-seconde] [flood]
```

| Argument | Betekenis | Standaard |
|---|---|---|
| `dagen` | lengte van het gesimuleerde logboek | 21 |
| `ruis-per-seconde` | achtergrondverkeer (willekeurige bronnen) | 4 |
| `flood` | aantal nep-pogingen in een aanval van 120 seconden op dag 2,6 | 2000000 |

Voorbeelden: `.\silklog.exe bench` (standaard, ongeveer 23 s), `.\silklog.exe bench 21 20 5000000`
(meer ruis en een grotere flood), `.\silklog.exe bench 5 2 20000` (snel, een paar seconden).

**Over de seed (gemeten, let op):** `SILKLOG_SEED` bestaat, maar werkt **niet** op `bench`. De testscans en de
ruis in `bench` komen uit een vaste generator (elke run dezelfde scenario's). SilkLog zelf trekt per bron een
geheim alarmniveau (8, 9 of 10 poorten) uit willekeurigheid van het besturingssysteem. Daardoor verschillen de
SilkLog-tijden per run een paar uur. Bij drie runs op `bench 5 2 20000` zag ik S3: 7, 7 en 9 uur, en
S4: 48, 54 en 54 uur, ook met `SILKLOG_SEED=42` ingesteld. Draai `bench` dus een paar keer en kijk of de
conclusie blijft staan. Een vaste seed werkt wel bij `demo`, `replay` en `watch` op een nieuwe map:

```
$env:SILKLOG_SEED = 7      # PowerShell, alleen voor dit venster
.\silklog.exe replay pfirewall-demo.log uitvoer-test
```

Zonder seed is de keuze per start anders; met dezelfde seed en dezelfde invoer zijn de alarmen hetzelfde
(gemeten: twee runs met seed 7 gaven identieke uitvoer).

### De tabel lezen

`bench` print eerst een tabel met snelheid en geheugen per programma, daarna deze:

| scenario | zeek-5min | psd-3s | silklog |
|---|---|---|---|
| S3 1 probe per uur (30 poorten) | gemist | gemist | 7.0 uur |

- Elke rij is een gesimuleerde scanner. De cel is de tijd tussen de start van de scan en het eerste alarm.
- **gemist** betekent: geen alarm voordat de simulatie eindigde.
- De kolommen `zeek-5min` en `psd-3s` zijn **eigen nabouwsels** in `rust/src/main.rs` van de regels van Zeek
  (unieke poorten per bron per tijdvak van 5 minuten, drempel 15) en van iptables `psd` (vergeten na 3
  seconden zonder pakket). Het is niet de echte software. Niveau 3 hieronder zet SilkLog naast echte tools.
- Gemeten bij standaardinstellingen (`bench` zonder argumenten): S1 snel scannen wordt door alle drie direct
  gezien (0 s). S2 (nmap -T0, een poort per 5 minuten) 35 tot 45 minuten door SilkLog, gemist door beide
  anderen. S3, S4 en S6 (verspreid over 25 adressen) alleen door SilkLog. Bij `bench` met 21 dagen vangt
  SilkLog ook S8, S9 en S10 (een poort per dag, tot 192 uur).
- **Let op de lengte:** S9 en S10 duren zelf lang. Met `dagen` kleiner dan ongeveer 19 staat daar "gemist"
  omdat de simulatie eerder stopt, niet omdat SilkLog faalt. Gebruik voor die rijen de standaard 21 dagen.
- Onderaan: "alerts buiten de scenario's" is het aantal vals alarm. Bij de standaardinstellingen 0 voor alle
  drie (gemeten).

Een eerlijke tegenvoorbeeld uit dezelfde tabel: SilkLog gebruikt ongeveer 64 MB en verwerkt ongeveer 2 miljoen
regels per seconde; de twee nabouwsels zijn sneller en kleiner. Het lange geheugen kost dus echt iets.

## Niveau 2: op je eigen laptop installeren

1. Dubbelklik `silklog.exe`, kies **2 (Installeren en starten)**, bevestig het beheerdersvenster (UAC).
   De installer zet Windows Firewall-logging aan voor geblokkeerde en toegestane verbindingen, maakt een geplande
   taak en een snelkoppeling. In `HANDLEIDING.md` staat precies wat er verandert. Het dashboard staat daarna op
   `http://127.0.0.1:7455` (alleen bereikbaar vanaf die laptop).
2. Zoek het IP-adres van de laptop (`ipconfig`) en doe vanaf een **tweede eigen apparaat in hetzelfde
   thuisnetwerk** (met nmap, bij -sS met beheerdersrechten of root) een trage scan:

   ```
   nmap -Pn -sS --scan-delay 1h -p 1-30 <ip-van-laptop>
   ```

   Dat is 30 poorten met een uur ertussen: ruim een dag. Sneller: `-T0` (5 minuten tussen pogingen), of
   `--scan-delay 10m`. `-Pn` slaat het pingen over. Poorten die dicht of geblokkeerd zijn tellen ook, want
   Windows logt geblokkeerde pogingen.
3. Kijk na uren of dagen in het dashboard. Verwacht: een alarm van het type **bron** met je tweede apparaat,
   het aantal poorten en hoe lang de scan duurde. Bij `--scan-delay 1h` ligt het alarm rond de 8e tot 10e
   poort, dus na ongeveer 8 tot 10 uur (in de simulatie 7 tot 9 uur; een echte meting op jouw laptop kan
   afwijken en is nog niet door mij uitgevoerd).
4. Controleer ook of het logboek echt gevuld is: `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`, of
   `silklog status`.
5. **Verwijderen:** Windows Instellingen, Apps, SilkLog verwijderen (of `silklog verwijder`, of menukeuze 4).
   De oude firewall-instellingen worden teruggezet.

Beperking: een laptop achter een thuisrouter krijgt weinig verkeer van buiten. De test hierboven werkt omdat
het tweede apparaat zelf in het thuisnetwerk zit.

## Niveau 3: naast echte detectiesoftware

In de map `vergelijking/` (naast dit pakket in het project) staat een onafhankelijke vergelijking met echte
IDS-software. De uitkomsten staan in `vergelijking/RESULTAAT.md`. Lees die zelf; dit document claimt daar
niets over. Daar staan ook de opnames (pcap) om het zelf te herhalen.

Eerder eigen labtest (Docker, echte nmap-scans, nabouwsels van de baselines): `lab/RESULTAAT.md`.

Bron voor de 5 minuten: in `scan.zeek` van Zeek v5.0.0 staan `addr_scan_interval` en `port_scan_interval` op
5 minuten, `port_scan_threshold` 15 en `addr_scan_threshold` 25
(`https://raw.githubusercontent.com/zeek/zeek/v5.0.0/scripts/policy/misc/scan.zeek`, zelf gelezen). Het zijn
**standaardwaarden** (`&redef`): het script zegt zelf dat een groter interval tragere scanners vangt maar meer
vals alarm geeft. Een beheerder kan het dus verhogen.

## Wat SilkLog wel en niet bewijst

Wel:
- Een tijdvenster van 5 minuten ziet geen scan van een poort per uur; dat volgt uit de regels zelf.
- Een vast geheugen met een lange herinnering kan zo'n scan binnen uren tot dagen toch aanwijzen, ook bij veel
  ruis en een flood met miljoenen nep-bronnen, binnen ongeveer 64 MB (gemeten in `bench`).

Niet:
- Dat enterprise-systemen zo ingesteld staan. De 5 minuten zijn standaardwaarden; een beheerder kan het venster
  vergroten, tegen meer vals alarm en geheugen. Echte IDS-producten (Suricata, Snort, commerciele) zijn hier niet
  getest, behalve wat in `vergelijking/RESULTAAT.md` staat.
- Dat SilkLog beter is op elke dimensie: het is trager en gebruikt meer geheugen dan de nabouwsels.
- Dat het voordeel in een echt netwerk even groot is: de scenario's en de ruis in `bench` zijn zelfgemaakt. Het
  eindoordeel hangt af van echte verkeersdata, die ik hier niet heb.
- Dat een alarm een aanval is: een alarm zegt "systematisch poorten proberen", niet wie of waarom.
- Dat scans met een lager tempo altijd gevangen worden: bijvoorbeeld 6 poorten, 18 dagen stilte, 6 poorten
  (S9) werd in de standaardsimulatie nog gevangen (na 433 uur), maar bij een lager tempo dan een poort per
  dag of een kortere herinnering is dat niet gemeten.
- Het is nog geen volwaardig vervangend product: een klein eigen project met enkele logformaten (Windows
  pfirewall.log, netfilter LOG, tcpdump-SYN-regels).
