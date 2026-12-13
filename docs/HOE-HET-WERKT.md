# Hoe SilkLog werkt

Technische uitleg voor wie wil weten wat er onder de motorkap gebeurt. De
getallen komen uit de code (`rust/src/main.rs`, `rust/src/persist.rs`) en uit
de metingen in [`PLAN.md`](../PLAN.md). Waar een getal uit de code is
uitgerekend, staat dat erbij.

## In het kort

SilkLog houdt per bron-IP een vingerafdruk van vaste grootte bij: welke
poorten die bron heeft geprobeerd en welke eigen hosts hij raakte. Die
vingerafdruk is een bitmap, geen lijst. Een bron kost daardoor altijd
evenveel geheugen, of hij nu 3 of 3.000 poorten probeert, en elk event kost
een vast aantal stappen. Wat uit het werkgeheugen valt, wordt samengevouwen
tot 15 bytes en blijft 100 dagen bewaard. Het geheugen staat bij het starten
vast (rond de 65 MB) en groeit daarna niet meer.

## Het probleem: korte vensters

| Detector | Wat hij onthoudt | Hoe lang | Drempel (standaard) |
|---|---|---|---|
| Zeek `scan.zeek` (v5.0.0) | per bron: unieke poorten en hosts | epoch van **5 minuten** | 15 poorten of 25 hosts |
| iptables `xt_psd` | per bron: gewogen poortsom | vergeten na een gat van **3 seconden** | gewicht 21 (poort ≤ 1024 telt 3, andere 1) |
| Snort sfPortscan | tellers per bron en doel | 60, 90 of 600 s (sense level low, medium, high) | afhankelijk van het sense level |
| **SilkLog** | per bron: 2 × 512 bits poorten, 256 bits hosts | **1–2 weken volledig, 100 dagen samengevouwen** | 8, 9 of 10 poorten (geheim per bron) |

Bestaande detectors bewaren per bron een set of lijst van poorten. Bij
miljoenen bron-IP's (de achtergrondruis van het internet) loopt dat vol, dus
kiezen ze een kort venster: goedkoop, maar vergeetachtig. Elke scan die
trager is dan het venster valt erdoorheen. `nmap -T0` wacht 5 minuten tussen
twee probes en ziet Zeek daardoor nooit. Hetzelfde geldt voor scans die over
veel adressen verspreid zijn, want die tellen per IP. Het script
`scan.zeek` staat bovendien niet meer in Zeek `master`, dus nieuwe
Zeek-versies doen standaard helemaal geen scan-detectie meer.

SilkLog draait het om: een vaste bitmap per bron maakt een lang geheugen
betaalbaar.

## Overzicht

```
 firewall-log: pfirewall.log | netfilter/nftables LOG | tcpdump SYN
        │  parse: (tijd, bron, doel, poort)
        ▼
 ruisleerder ─ 65.536 vervallende gewichten, één per poort (halfwaardetijd 2 dagen)
        │
        ├──────────────► bron-laag (per IP)
        │                  portier      2^20 plekken × 8 B: één poort = één slot
        │                  hete tabel   100.000 bronnen, elk:
        │                               poortkaart 512 bits, deze week + vorige week
        │                               hostkaart 256 bits, 64-bits lange-termijnkaart
        │                  koude opslag 2^20 plekken × 15 B, tot 100 dagen
        │
        └─ alleen zeldzame poorten ─► prefix-laag (per /24 en /64)
                           portier      2^18 plekken × 8 B
                           hete tabel   20.000 netwerken, plus ledenkaart van 64 bits
        │
        ▼  alarm
 alarmen.log · dashboard (127.0.0.1:7455) · Obsidian-vault
 state.fwr: de hele toestand, atomisch weggeschreven
```

De capaciteiten (100.000 bronnen, 20.000 netwerken, 2^20 koude plekken) zijn
de waarden waarmee `Fw::new` in de code wordt aangeroepen.

## 1. Poortkaarten van 512 bits over twee weekgeneraties

Elke bron in de hete tabel heeft twee poortkaarten van 512 bits (8 × `u64`,
64 bytes per kaart): `cur` voor deze week en `prev` voor de vorige week. De
generatie is `g = ⌊t / 7 dagen⌋` in logtijd.

- Komt een bron terug in de week direct na zijn laatste generatie, dan schuift
  `cur` door naar `prev` en begint `cur` leeg.
- Is hij twee weken of langer weg, dan zijn beide kaarten leeg. Wat eruit
  valt, gaat niet verloren maar naar de lange-termijnkaart (zie §6).
- Er wordt alleen vooruit geroteerd. Een klok die terugspringt, wist dus nooit
  de poorten van deze week.

Het volledige venster is daardoor altijd 1 tot 2 weken: de lopende week plus
de vorige.

**Welk bit hoort bij een poort.** `b = (perm[poort] XOR h) mod 512`. Daarin is
`perm` een geheime permutatie van alle 65.536 poortnummers en `h` de geheime
SipHash van het bron-adres (zie §10). Welke poorten een bit delen, hangt van
de geheime permutatie af. Een aanvaller kan dus niet uitrekenen welke poorten
hij op hetzelfde bit kan stapelen om onder de drempel te blijven.

Daarnaast heeft elke bron:

- een **hostkaart** van 256 bits: welke eigen hosts hij raakte
  (`mix(doel XOR dkey) mod 256`, met een geheime sleutel `dkey`);
- de **eerste 8 verschillende poorten** als gewone getallen, voor de vault en
  voor de ernst van een alarm;
- een **hitscore** die per dag halveert, voor het verdringen (§4).

## 2. Linear counting: het aantal poorten uit een bitmap

Het aantal unieke poorten volgt uit het aantal enen in de kaart (Whang e.a.,
1990). Met `m` bits waarvan `z` op nul staan:

```
n̂ = −m · ln(z / m)
```

Botsingen (twee poorten op één bit) zijn daarin meegerekend. De code rekent
de schatting één keer vooruit uit in een tabel (`lc_table`) voor `m` = 512
(poorten), 256 (hosts) en 64 (de gevouwen kaart en de ledenkaart van een
netwerk). Een schatting is daarmee één `popcount` en één opzoeking.

Uit de formule berekend, voor `m = 512`:

| Enen in de kaart | Geschat aantal poorten |
|---|---|
| 8 | 8,06 |
| 9 | 9,08 |
| 10 | 10,10 |
| 256 | 354,9 |
| 512 (vol) | 3.194 (`m · ln m`, de bovengrens) |

Rond de drempel van 8 tot 10 poorten is de schatting dus vrijwel exact. Een
botsing kost hooguit één extra probe voordat het alarm komt. Dat is in de
benchmarks ook zo gemeten ("af en toe 1 probe later door een hash-botsing").

## 3. Geheime drempel per bron

Een bron geeft een alarm zodra de geschatte poortsom de drempel haalt. Die
drempel is per bron anders en geheim:

```
drempel = 10 − (h >> 40) mod 3      → 8, 9 of 10 poorten
```

Wie de standaard kent, weet dus nog niet bij welke poort zijn eigen adres
alarm geeft. Per bron gaat er één alarm af; daarna staat `alerted` aan.

## 4. Portier en hete tabel

**Portier (doorkeeper).** De meeste bronnen op internet proberen één poort en
komen nooit terug. Gespoofte bronnen in een flood ook. Zo'n bron krijgt geen
volle entry van ongeveer 250 bytes, maar een slot van 8 bytes in de portier:
een vingerafdruk van 32 bits, de poort en een hulpveld (16 + 16 bits).
Pas bij een tweede, *andere* poort wordt hij een volle entry, en dan gaan
beide poorten mee. Dezelfde poort nog eens verandert niets. Een bron die al in
de koude opslag staat (§5), slaat de portier over.

De portier heeft 2^20 plekken voor bronnen (8 MiB) en 2^18 voor netwerken
(2 MiB). Een nieuwe bron overschrijft wat in zijn plek stond. Het nadeel: onder
een flood kan de eerste poort van een nieuwe bron verloren gaan. Dat is
hooguit één poort. Het voordeel: een flood raakt de hete tabel niet.

**Hete tabel en verdringen.** De hete tabel is een vaste array van 100.000
entries met een hashindex. Is hij vol, dan gaat de *minst verdachte* entry
eruit, niet de oudste:

1. Kies een willekeurige plek en bekijk de 16 entries vanaf daar.
2. Score per entry: `poorten × 4 + hosts × 2 + hits / (1 + dagen sinds laatste contact)`.
3. De laagste score gaat naar de koude opslag en maakt plaats.

De scores staan in een aparte, compacte lijst van 12 bytes per entry. De 16
kandidaten liggen daardoor in 3 cachelijnen achter elkaar, in plaats van op 16
willekeurige plekken in het geheugen. Een aanvaller die de tabel vult met
miljoenen gespoofte bronnen, drukt zo alleen zijn eigen rommel eruit: een
trage scanner met een paar poorten scoort hoger dan een bron met één poort.
Met LRU (oudste eruit) raakt de trage scanner wel kwijt; dat is getest.

## 5. Koude opslag: 2^20 plekken, 100 dagen

Een verdrongen bron wordt samengevouwen tot 15 bytes:

| Veld | Grootte | Inhoud |
|---|---|---|
| vingerafdruk | 4 B | 32 bits uit de SipHash van het adres (nooit 0) |
| poortkaart | 8 B | de 512 bits, gevouwen tot 64 bits (`OR` van de 8 woorden) |
| aantal | 1 B | het geschatte aantal poorten, exact bewaard (max. 255) |
| dag | 2 B | dagnummer, voor het vergeten na 100 dagen |

Met 2^20 = 1.048.576 plekken is dat 15,7 MB (uitgerekend). Regels:

- **Eenmalige bronnen komen er niet in** (aantal < 2). Spoofs kunnen zo geen
  echt bewijs wegdrukken.
- **Een zwakkere entry overschrijft geen sterkere**, zolang de sterkere nog
  geen 100 dagen oud is. Een flood kan de koude opslag dus ook niet leegvegen.
- **Komt het adres terug**, dan haalt de portier hem meteen naar de hete
  tabel en gaan de gevouwen kaart en het aantal weer mee. De koude plek komt
  daarmee vrij.
- Na 100 dagen telt een plek als leeg.

Zonder deze laag miste het prototype bij veel ruis de traagste scan (1 probe
per 6 uur): de bron werd tussen twee probes verdrongen en begon telkens
opnieuw.

## 6. Lange termijn in de entry zelf

Ook een bron die in de hete tabel blijft, kan langer stil zijn dan het venster
van twee weken. Bij elke rotatie worden de poorten die uit het venster vallen
in de 64-bits lange-termijnkaart van de entry gevouwen, met een exacte telling
(`cold_n`) en het dagnummer. De schatting van het aantal poorten is daarna het
maximum van:

1. linear counting op de hete kaart (512 bits);
2. linear counting op de 64-bits vereniging van de gevouwen hete kaart en de
   lange-termijnkaart;
3. `cold_n` + bits in de hete kaart − overlap tussen beide (in 64 bits).

Pas na 100 dagen zonder rotatie met nieuwe poorten wordt de lange-termijnkaart
gewist. Het kost geen extra geheugen: de velden zaten al in de entry.

Gemeten in de benchmark: een bron die 6 poorten probeert, 18 dagen stil is en
dan nog 6 poorten probeert, wordt na de tweede reeks gevangen. Een bron die 1
poort per dag probeert, na 8 tot 11 dagen.

## 7. Ruisleerder met opwarmtijd

Poorten als 22, 23, 445 en 3389 worden door het hele internet de hele dag
geprobeerd. De ruisleerder houdt per poort een gewicht bij (65.536 × `f64`,
512 KiB) dat met een halfwaardetijd van 2 dagen vervalt.

Vervallen gebeurt met *forward decay*: in plaats van alle gewichten steeds te
verlagen, krijgt elke nieuwe probe een gewicht `g = 2^((t − t0) / 2 dagen)`.
De verhoudingen zijn dan precies die van vervallende tellers, en een probe
kost één optelling. Pas als `g` boven 10^12 komt, worden alle gewichten één
keer teruggeschaald; uit de formule volgt dat dat ongeveer eens per 80 dagen
logtijd is.

Een poort is **gewoon** als hij meer dan 0,1% van alle (vervallen) probes
heeft, maar pas nadat de leerder het equivalent van **10.000 probes** heeft
gezien. Zonder die opwarmtijd zou in het begin, met nog maar een handvol
probes, elke poort boven de 0,1% zitten en dus "gewoon" heten.

De leerder bepaalt twee dingen:

- **Ernst.** Een bronalarm is *laag* als alle voorbeeldpoorten gewoon zijn,
  anders *hoog*. Zo verdrinken echte alarmen niet in Mirai-achtig
  internetlawaai.
- **De prefix-laag ziet alleen zeldzame poorten** (§8). In het prototype gaf
  de prefix-laag zonder dit filter 514 valse alarmen op cloud-netwerken, met
  het filter nog 2.

## 8. Prefix-laag: /24 en /64

Een scan kan over veel adressen verspreid zijn: een botnet in één netwerk, of
IPv6, waar elke probe uit een nieuw adres binnen dezelfde /64 kan komen. Per
adres blijft zo'n scan onder de drempel. Daarom telt SilkLog ook per netwerk:
`/24` voor IPv4 en `/64` voor IPv6.

- Zelfde opbouw als de bron-laag: portier (2^18 plekken), hete tabel (20.000
  netwerken), poortkaarten van 512 bits over twee weken.
- Een netwerkentry heeft ook een **ledenkaart** van 64 bits: welke adressen
  uit het netwerk bijdroegen.
- Alleen **zeldzame poorten** tellen mee (§7).
- Alarm bij **minstens 25 poorten** én **minstens 3 verschillende bronnen**
  (linear counting op de ledenkaart). Een netwerkalarm heeft altijd ernst
  hoog.
- Geen koude opslag en geen lange termijn: het venster is 1 tot 2 weken.

## 9. Wat een event kost

Per regel uit het log:

1. ruisleerder: één optelling (en eens per seconde logtijd een nieuwe `g`);
2. bron-laag: één opzoeking in de hashindex; voor een onbekende bron één
   SipHash, één koude plek en één portierplek; bij een volle tabel 16 scores;
3. een paar bitbewerkingen en een `popcount` over 8 woorden;
4. hetzelfde voor de prefix-laag, als de poort zeldzaam is.

Dat is een vast aantal stappen, onafhankelijk van het aantal bronnen of
events: **O(1) per event**. Alle tabellen worden bij het starten in één keer
gereserveerd, dus er wordt onderweg niets bijgemaakt. Alleen de lijst met
alarmen groeit, met het aantal alarmen.

### Geheugenbudget

| Onderdeel | Grootte | Bron |
|---|---|---|
| Hete tabel bronnen | 100.000 entries van ~250 B, plus scorelijst en index | code |
| Hete tabel netwerken | 20.000 entries, plus scorelijst en index | code |
| Koude opslag | 2^20 × 15 B = 15,7 MB | uitgerekend |
| Portiers | (2^20 + 2^18) × 8 B = 10,5 MB | uitgerekend |
| Ruisleerder | 65.536 × 8 B = 0,5 MB | uitgerekend |
| **Totaal, gemeten** | **64–67 MB**, vast plafond | `PLAN.md` |

## 10. Geheime sleutels: SipHash en permutatie

Bij de eerste start haalt SilkLog een seed uit de willekeur van het
besturingssysteem. Daaruit volgen:

- twee SipHash-sleutels van 64 bits voor `h`, de hash van elk adres. Uit `h`
  komen de plek en de vingerafdruk in de portier en de koude opslag, de
  verschuiving van de poortkaart en de geheime drempel;
- een geheime permutatie van de 65.536 poortnummers (Fisher-Yates);
- de sleutel `dkey` voor de host- en ledenkaarten.

De hashindex van de hete tabellen gebruikt daarnaast de standaard SipHash van
Rust met eigen willekeurige sleutels. Zonder geheime sleutels kan een
aanvaller botsingen uitrekenen: adressen kiezen die op dezelfde plek in de
portier of de koude opslag vallen, of poorten die op hetzelfde bit vallen.

De seed staat in de snapshot. Na een herstart worden de sleutels en de
permutatie daaruit opnieuw afgeleid, zodat alle hashes in het geheugen geldig
blijven. Behandel `state.fwr` daarom als geheim: wie het bestand heeft, kent de
sleutels.

## 11. Snapshot: atomisch, en de herstarttest

`state.fwr` bevat de hele toestand (formaat `FWR1`, little-endian, vaste
indeling):

| Deel | Grootte |
|---|---|
| kop: `FWR1`, seed, toestand van de RNG, ruisleerder (4 × `f64`) | 52 B |
| gewichten van de ruisleerder | 65.536 × 8 B |
| hete tabel bronnen, hete tabel netwerken | per gebruikte entry 246 B + 12 B score |
| koude opslag | 2^20 × 15 B |
| beide portiers | (2^20 + 2^18) × 8 B |
| alarmen | 55 B per alarm |

Bij een lege tabel is dat 26,7 MB, met volle tabellen rond de 58 MB. Gemeten:
26,7 MB (lab) en 57,7 MB (volle demo); het maximum is ongeveer 61 MB. Het
bestand groeit niet mee met het aantal pogingen, alleen met het aantal
alarmen. Opslaan en laden kosten elk minder dan 0,1 s.

**Atomisch wegschrijven.** De snapshot wordt eerst in het geheugen opgebouwd,
dan naar `state.fwr.tmp` geschreven, met `fsync` naar de schijf gedwongen en
pas daarna met een `rename` over het oude bestand gezet. Valt de stroom uit,
dan staat er altijd een complete snapshot: de oude of de nieuwe. Bij het
laden controleert SilkLog de kop, of het bestand niet is afgekapt, of een
tabel niet groter is dan zijn capaciteit en of er geen bytes over zijn.

**Wanneer.** De dienst slaat op direct na het starten, elke 15 minuten en
ongeveer 30 seconden na een nieuw alarm. In `positie.txt` staat tot waar het
log gelezen is. Valt de computer uit, dan leest SilkLog de regels sinds de
laatste snapshot opnieuw uit het log.

**De herstarttest.** `silklog demo` slaat halverwege op, laadt de snapshot en
draait verder. Dat geeft **identieke** alarmen als dezelfde run zonder
herstart. Ook met de lab-log getest: in twee helften verwerkt, met een
herstart ertussen, geeft dezelfde uitkomst als in één keer (5 van de 5
sleutels).

## 12. Benchmarks

`silklog bench [dagen] [ruis/s] [flood]` (standaard 21 dagen, 4 ruis-events
per seconde, een flood van 2 miljoen gespoofte bronnen) bouwt één workload en
laat drie detectors er in Rust op één kern overheen lopen: een Zeek-achtige
(5 minuten, 15 poorten), een psd-achtige (3 seconden, gewicht 21) en SilkLog.
De workload: achtergrondruis (80% terugkerende bronnen op gangbare poorten,
20% eenmalige bronnen op een willekeurige poort), de flood op dag 2,6 en 8
scanscenario's.

| | events/s (1 kern) | piekgeheugen, 9 M events (flood 2 M) | piekgeheugen, 26 M events (flood 8 M) |
|---|---|---|---|
| Zeek-achtig | 2,4–2,6 M | 162 MB | 646 MB |
| psd-achtig | 2,0 M | 53 MB | 211 MB |
| **SilkLog** | **3,2–3,3 M** | **64 MB** | **67 MB (vast plafond)** |

Zeek en psd groeien mee met het aantal bronnen; SilkLog niet. Bij vier keer
zoveel flood werd de Zeek-achtige vier keer zo groot.

| Scenario | Zeek-achtig | psd-achtig | SilkLog: tijd tot alarm |
|---|---|---|---|
| Snelle scan: 1000 poorten, 10 ms ertussen | gevangen | gevangen | gevangen |
| `nmap -T0`: 1 poort per 5 min, flood er middenin | gemist | gemist | 35–45 min |
| 1 poort per uur | gemist | gemist | 7–9 uur |
| 1 poort per 6 uur | gemist | gemist | 42–54 uur |
| Verspreid over een /24: 25 adressen × 4 poorten | gemist | gemist | 12 uur |
| IPv6: elke probe een nieuw adres in één /64 | gemist | gemist | 48 min |
| 6 poorten, 18 dagen stil, weer 6 poorten | gemist | gemist | na de tweede reeks |
| 1 poort per dag | gemist | gemist | na 8–11 dagen |
| **Totaal** | **1 van 8** | **1 van 8** | **8 van 8** |
| Valse alarmen | 0 | 0 | 0 |

**Wat dat betekent voor een gewoon bedrijf** (bronnen in `PLAN.md`):

- Een IP-adres op internet krijgt ongeveer 3.000 scanpakketten per dag (Akamai,
  *Scanning the Scanners*, IMC 2019). Voor een heel /24 is dat ongeveer 9 per
  seconde: 0,0003% van één kern.
- Een MKB-firewall als de FortiGate 100F haalt maximaal 56.000 nieuwe
  TCP-sessies per seconde. Ook als elke sessie een scanpoging was, kost dat
  SilkLog 1,7% van één kern.

## 13. Grenzen

Eerlijk is eerlijk. Dit vangt SilkLog niet, of niet helemaal:

- **Onder de drempel blijven.** Wie per adres minder dan 8 verschillende
  poorten probeert binnen het geheugen, krijgt geen bronalarm. Dat is de prijs
  van weinig valse alarmen. De geheime drempel per bron maakt het alleen
  lastiger om precies op de grens te gaan zitten.
- **Verspreid over het hele internet.** Een botnet dat vanaf duizenden losse
  adressen elk 1 of 2 poorten probeert, ziet de bron-laag niet. De prefix-laag
  ziet het alleen als de adressen in één /24 of /64 vallen.
- **De eerste poort onder een flood.** De portier kan die kwijtraken (§4).
- **Gewone poorten in de prefix-laag.** Een verspreide scan over alleen
  populaire poorten filtert de ruisleerder weg; per adres telt hij wel.
- **Decoys en idle-scans.** Bij `nmap -D` krijgen ook de nepadressen een
  alarm. Bij een idle-scan zie je de zombie, niet de scanner.
- **CGNAT.** Honderden gebruikers achter één adres: één besmette gebruiker
  maakt van het hele adres een scanner.
- **Blokkeren.** SilkLog meldt alleen. Het past de firewall niet aan.

## Bronnen

- Whang, Vander-Zanden en Taylor (1990), *A linear-time probabilistic
  counting algorithm for database applications*: linear counting.
- Jung, Paxson e.a. (2004), *Fast Portscan Detection Using Sequential
  Hypothesis Testing*: een scanner herkennen aan mislukte pogingen.
- Venkataraman, Song e.a. (2004), *New Streaming Algorithms for Fast Detection
  of Superspreaders*: bronnen met veel unieke doelen vinden in vast geheugen.
- Zeek `scan.zeek` v5.0.0, xtables-addons `xt_psd`, Snort `README.sfportscan`:
  de vensters en drempels in de tabel bovenaan.
