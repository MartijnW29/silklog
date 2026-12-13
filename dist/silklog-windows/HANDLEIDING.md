# SilkLog – handleiding

*SilkLog spant een fijne draad door je firewall-log. Elke trage poging blijft er
100 dagen aan hangen, terwijl Zeek en psd hem na een paar minuten al vergeten zijn.*

## Wat is SilkLog

SilkLog leest de logboeken van je firewall en zoekt naar **poortscans**: iemand die
één voor één deuren (poorten) van je computer of netwerk probeert, op zoek naar een
die openstaat.

Snelle scans vallen bijna altijd op. Slimme aanvallers scannen daarom **langzaam**:
één poging per uur, per dag, of verspreid over weken. Bekende hulpmiddelen vergeten
zo'n poging snel weer: Zeek na ongeveer 5 minuten, psd zelfs na 3 seconden. Een
trage scan glipt daar dus gewoon tussendoor.

SilkLog onthoudt pogingen tot **100 dagen** lang. Daardoor ziet het ook een scan
die zich over weken uitstrekt. Toch blijft het geheugen klein en vast: **hooguit
ongeveer 65 MB**, hoe lang het ook draait en hoeveel verkeer er ook langskomt.
En het is snel: zo'n **3 miljoen logregels per seconde** op één processorkern.

## Wat heb je nodig

- Windows 10 of Windows 11, 64-bit
- Beheerdersrechten op de computer (voor het installeren)
- Optioneel: [Obsidian](https://obsidian.md) (gratis), als je de alarmen als
  netwerk-plaatje wilt bekijken

## Installeren

Alles zit in één bestand: **`silklog.exe`**.

1. Pak de zip uit (rechtsklik → **Alles uitpakken…**) en dubbelklik op **`silklog.exe`**.
   (`installeer.bat` doet hetzelfde als menukeuze 2.)
2. Zie je *"Windows heeft uw pc beschermd"*? SilkLog is nieuw en Windows kent het nog
   niet. Klik op **Meer info** → **Toch uitvoeren**.
3. Kies in het menu **2 Installeren en starten**.
4. Klik op **Ja** in het UAC-venster. Een venster laat stap voor stap zien wat er gebeurt.
5. Aan het eind opent het **live dashboard** vanzelf in je browser.

Het menu (dubbelklik `silklog.exe`, of **SilkLog** in het Startmenu):

| Keuze | Wat |
|---|---|
| 1 | Dashboard openen |
| 2 | Installeren en starten / bijwerken |
| 3 | Demo bekijken, zonder installatie (21 dagen gesimuleerd verkeer) |
| 4 | Verwijderen |
| 5 | Uitleg en commando's |

Bijwerken: start de nieuwe `silklog.exe` en kies 2. Het geheugen blijft bewaard.

## Wat de installer verandert

Zodat je precies weet wat er op je computer gebeurt:

| Wat | Waar | Waarom |
|---|---|---|
| Programma | `C:\Program Files\SilkLog\silklog.exe` | SilkLog zelf (plus LICENSE en deze handleiding) |
| Gegevens | `C:\ProgramData\SilkLog\` | Geheugen, alarmen, dashboard en Obsidian-vault |
| Firewall-logging **aan** | alle profielen (domein, privé, openbaar) | SilkLog heeft het logboek nodig: `C:\Windows\System32\LogFiles\Firewall\pfirewall.log` (max. 32 MB, Windows houdt dat zelf bij) |
| Oude firewall-instellingen bewaard | `C:\ProgramData\SilkLog\firewall-instellingen-voor-installatie.json` | Bij verwijderen worden ze precies teruggezet |
| Geplande taak **"SilkLog"** | Taakplanner | Start SilkLog automatisch bij het opstarten van Windows, ook als niemand is ingelogd |
| Snelkoppeling **"SilkLog dashboard"** | Bureaublad (voor alle gebruikers) | Opent het dashboard |
| Schrijfrechten voor **Gebruikers** | `C:\ProgramData\SilkLog\vault` | Zodat Obsidian, dat als gewone gebruiker draait, daar zijn instellingenmap `.obsidian` kan maken |

De oude firewall-instellingen worden maar één keer bewaard: bij de allereerste
installatie. Opnieuw installeren overschrijft ze dus nooit.

## Bekijken

### Het dashboard

Dubbelklik op **SilkLog dashboard** op je bureaublad. Het **live dashboard** opent op
**http://127.0.0.1:7455** (7455 = SILK op een telefoontoets). Dat adres werkt alleen op
deze computer; andere computers en websites kunnen er niet bij. Bij een nieuw alarm
ververst het dashboard binnen 10 seconden, verder elke 2 minuten.

Draait de bewaking niet? Dan opent de laatste momentopname:
`C:\ProgramData\SilkLog\dashboard.html`. SilkLog slaat direct na het starten op,
daarna elke 15 minuten en ongeveer 30 seconden na een nieuw alarm.

### Obsidian

1. Open Obsidian.
2. Kies **Open folder as vault** en kies `C:\ProgramData\SilkLog\vault`.
3. Elk alarm is een notitie. Open de **Graph view** om te zien hoe alles met
   elkaar samenhangt: welke **bron** (IP-adres) welke **poorten** probeerde, en
   welk **netwerk** erachter zit.

Obsidian maakt in de vault een map `.obsidian` voor zijn eigen instellingen. De
installer heeft de groep Gebruikers daarom schrijfrechten op de vault-map gegeven.
Je hoeft daar zelf niets voor te doen.

### alarmen.log

`C:\ProgramData\SilkLog\alarmen.log` is een gewoon tekstbestand met één regel per
alarm. Handig als je liever geen browser of Obsidian gebruikt, of als je het met
een ander programma wilt doorzoeken.

## Wat betekent een alarm

Een alarm zegt: *"hier probeert iemand systematisch poorten, ook al gaat het traag."*

Er zijn twee soorten:

- **bron** – één IP-adres heeft in de loop van de tijd veel verschillende poorten
  geprobeerd.
- **netwerk** – de scan is verspreid over veel adressen uit hetzelfde netwerk
  (een IPv4-/24, dus 256 adressen, of een IPv6-/64). Elk adres apart lijkt
  onschuldig, samen zijn ze één scan.

En twee niveaus van **ernst**:

- **hoog** – er werden ook minder gebruikelijke poorten geprobeerd. Dit is het
  bekijken waard.
- **laag** – alleen heel gewone poorten, zoals 22 (SSH), 80 en 443 (websites) en
  3389 (Extern bureaublad). Die worden door het hele internet de hele dag
  geprobeerd. Goed om te weten, maar meestal geen reden voor paniek.

Tijden staan erbij zoals ze in het logboek staan. Bij de Windows Firewall is dat
je eigen, lokale tijd.

### Eerlijk is eerlijk

Een gewone thuis-pc zit achter een router. Die router houdt het meeste verkeer van
buiten al tegen, dus de pc ziet vooral verkeer uit je eigen thuisnetwerk. Op zo'n
pc zul je weinig of geen alarmen zien, en dat is prima.

SilkLog komt het best tot zijn recht op een **server of firewall met een publiek
IP-adres**, waar het internet rechtstreeks aanklopt. Draait die op Linux? Kijk dan
bij [Linux](#linux).

## Handmatig gebruiken

SilkLog is ook een gewoon opdrachtregelprogramma. Dubbelklik je op `silklog.exe`,
dan zie je de hulptekst met alle opdrachten. Open PowerShell en gebruik het
volledige pad:

```powershell
& "C:\Program Files\SilkLog\silklog.exe" demo C:\Temp\silklog-demo
```

De opdrachten:

| Opdracht | Wat het doet |
|---|---|
| `silklog watch <logbestand> <map>` | Volgt een logboek live. Schrijft in `<map>`: `state.fwr` (het geheugen), `positie.txt` (tot waar gelezen), `alarmen.log`, `dashboard.html` en de map `vault\`. Na een herstart gaat het verder waar het was. Gebruik `-` als logbestand om van standaardinvoer (stdin) te lezen. |
| `silklog watch <logbestand> <map> --eenmalig` | Verwerkt wat er nu in het logboek staat en stopt dan. |
| `silklog replay <logbestand> <map>` | Leest een heel logboek in één keer. Het geheugen in `<map>` loopt gewoon door. |
| `silklog demo <map>` | Proefdraai met 21 dagen nagebootst verkeer en 8 soorten trage scans, inclusief een herstart-test. |
| `silklog bench` | Meet snelheid en geheugen, vergeleken met detectie zoals Zeek en psd die doen. |

`watch` slaat meteen na het starten op, daarna elke 15 minuten, en ongeveer 30
seconden na een nieuw alarm. Stop je het met Ctrl+C of sluit je het venster, dan
slaat het eerst nog op. Valt de computer tussendoor uit, dan leest SilkLog de
regels sinds de laatste keer opslaan gewoon opnieuw uit het logboek. Er gaat dus
niets verloren.

SilkLog herkent deze logboeken vanzelf:

- Windows Firewall (`pfirewall.log`)
- Linux iptables/nftables LOG-regels (met `SRC=`, `DST=`, `DPT=`)
- tcpdump-uitvoer met SYN-pakketten (zie [Linux](#linux) voor een voorbeeld)

## Testen of het werkt

Je hoeft niet te wachten op een echte aanval. Draai de demo:

```powershell
& "C:\Program Files\SilkLog\silklog.exe" demo C:\Temp\silklog-demo
```

Open daarna `C:\Temp\silklog-demo\dashboard.html` in je browser. Je ziet dan de
alarmen van de nagebootste trage scans. De map `C:\Temp\silklog-demo` mag je
daarna gewoon weggooien; de echte installatie merkt er niets van.

## Opslag

| | Hoeveel |
|---|---|
| Werkgeheugen (RAM) | hooguit ongeveer 65 MB |
| Geheugenbestand `state.fwr` | 27 tot 61 MB, groeit **niet** mee met het aantal pogingen |
| Obsidian-vault | groeit met ongeveer 0,7 KB per alarm |

Ter vergelijking: wie alle ruwe logregels zou bewaren om hetzelfde te kunnen zien,
heeft veel meer nodig:

| Aantal pogingen | Ruwe logboeken | SilkLog |
|---|---|---|
| 10^6 (een miljoen) | ongeveer 200 MB | 27–61 MB |
| 10^12 (een biljoen) | ongeveer 200 TB | 27–61 MB |
| 10^18 (een triljoen) | ongeveer 200 EB | 27–61 MB |

## Problemen oplossen

**Ik zie nog geen alarmen.**
Dat is normaal. SilkLog meldt alleen echte scans, en een thuis-pc achter een
router krijgt er weinig. Wil je zien dat het werkt, draai dan de demo (zie
[Testen of het werkt](#testen-of-het-werkt)).

**Het dashboard is leeg of bestaat niet.**
1. Open **Taakplanner** (zoek in het Startmenu op "Taakplanner"), klik links op
   *Bibliotheek Taakplanner* en zoek de taak **SilkLog**. De status hoort
   *Wordt uitgevoerd* te zijn. Zo niet: rechtsklik → **Uitvoeren**.
2. Kijk of `C:\Windows\System32\LogFiles\Firewall\pfirewall.log` bestaat en groter
   wordt. Blijft het bestand leeg of bestaat het niet, dan staat de
   firewall-logging uit. Start `installeer.bat` dan opnieuw.
3. Kijk of `C:\ProgramData\SilkLog\state.fwr` bestaat. SilkLog slaat direct na het
   starten op; ontbreekt dat bestand een minuut na de start nog, dan draait de taak
   niet goed. Start `installeer.bat` dan opnieuw.

**SilkLog stoppen of starten.**
Open PowerShell als beheerder:

```powershell
Stop-ScheduledTask SilkLog
```

```powershell
Start-ScheduledTask SilkLog
```

**Het geheugen wissen en opnieuw beginnen.**
Open PowerShell als beheerder en doe dit in deze volgorde:

```powershell
Stop-ScheduledTask SilkLog
```

```powershell
Remove-Item C:\ProgramData\SilkLog\state.fwr, C:\ProgramData\SilkLog\positie.txt
```

```powershell
Start-ScheduledTask SilkLog
```

## Linux

SilkLog werkt ook op Linux, en daar komt het meestal het best tot zijn recht (op
een server of firewall met een publiek IP-adres). Er komt een apart Linux-pakket
met alle details. In het kort:

1. Laat de firewall nieuwe verbindingen loggen, bijvoorbeeld met iptables:

   ```sh
   iptables -I INPUT -p tcp --syn -m conntrack --ctstate NEW -j LOG --log-prefix "silklog "
   ```

   (Met nftables kan hetzelfde met een `log`-regel.)

2. Laat SilkLog het kernellogboek volgen.

   Heeft je systeem `/var/log/kern.log`, gebruik dan:

   ```sh
   silklog watch /var/log/kern.log /var/lib/silklog
   ```

   Heeft je systeem geen `/var/log/kern.log` (veel moderne distributies met
   alleen systemd-journal), lees dan het kernellogboek via journalctl. De `-`
   betekent: lees van standaardinvoer.

   ```sh
   journalctl -k -f -o short-iso-precise | silklog watch - /var/lib/silklog
   ```

3. Laat dit als systemd-service draaien, zodat het na een herstart vanzelf
   weer start.

Liever geen firewallregel toevoegen? Dan kan het ook met tcpdump, dat alleen de
SYN-pakketten (nieuwe verbindingspogingen) wegschrijft:

```sh
tcpdump -tttt -n -l 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' >> syn.log
```

en daarna `silklog watch syn.log /var/lib/silklog`.

## Verwijderen

Via **Instellingen → Apps → SilkLog → Verwijderen**, of dubbelklik `silklog.exe` en kies **4**
(of `verwijder.bat`). Klik op **Ja** in het UAC-venster. Het verwijderprogramma:

- stopt en verwijdert de geplande taak;
- zet de firewall-loginstellingen terug zoals ze vóór de installatie waren;
- verwijdert `C:\Program Files\SilkLog`, de snelkoppelingen en de vermelding in Apps;
- **vraagt** of je ook de gegevens in `C:\ProgramData\SilkLog` (geheugen, vault,
  alarmen) wilt wissen. Standaard blijven ze bewaard.

## Licentie

SilkLog is geen open source. Alle rechten voorbehouden; zie het bestand `LICENSE`.
