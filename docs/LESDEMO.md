# Draaiboek les-demo (10 minuten)

Doel: laten zien dat een detectievenster van 5 minuten een trage scan mist en dat SilkLog hem na uren wel ziet.
Alles hieronder is op deze laptop uitgeprobeerd met `dist/silklog-windows/silklog.exe`. Zeg tegen de docent wat
echt gemeten is en wat een simulatie is.

## Benodigdheden-checklist

- [ ] Laptop met `silklog.exe` (zip uitgepakt) en PowerShell, open in die map; niet afhankelijk van internet
- [ ] Het bestand `demo-scan.log` hieronder gegenereerd (kost 10 seconden; doe dit thuis)
- [ ] Een tweede venster met `.\silklog.exe bench 21 4 2000000` al een keer gedraaid (uitvoer als reserve
      bewaard, bijvoorbeeld naar `bench-reserve.txt`; duurt ongeveer 23 s)
- [ ] Een lege map voor de demo-uitvoer: `uitvoer-les`
- [ ] Schriftelijke toestemming van Martijn voor de docent (regel in `DOCENT.md`) en geen scan op het schoolnetwerk
- [ ] Optioneel: `vergelijking\RESULTAAT.md` open (alleen laten zien wat daar echt staat)
- [ ] Een papier of dia met de beperkingen (stap 6)

### Voorbereiding: opgenomen trage scan maken (thuis)

Dit maakt een Windows-firewalllog met een trage scan (een poort per uur, 30 uur), een snelle scan van 100
poorten in 2 seconden en wat gewone ruis. Het is **synthetisch**, geen echte nmap-opname.

```powershell
$b = Get-Date '2026-12-01 08:00:00'
$r = @()
for ($i=0; $i -lt 30; $i++) { $r += [pscustomobject]@{t=$b.AddHours($i); s='203.0.113.50'; p=3000+$i} }
for ($i=0; $i -lt 100; $i++) { $r += [pscustomobject]@{t=$b.AddHours(2).AddMilliseconds($i*20); s='198.51.100.7'; p=1+$i} }
for ($i=0; $i -lt 40; $i++) { $r += [pscustomobject]@{t=$b.AddHours($i*0.7); s="192.0.2.$(10+$i%30)"; p=@(22,80,443,3389)[$i%4]} }
$k = '#Version: 1.5','#Software: Microsoft Windows Firewall','#Time Format: Local','#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path'
$k + ($r | Sort-Object t | ForEach-Object { '{0:yyyy-MM-dd HH:mm:ss} DROP TCP {1} 192.168.1.20 50000 {2} 44 S 1 0 8192 - - - RECEIVE' -f $_.t,$_.s,$_.p }) | Set-Content demo-scan.log -Encoding ascii
```

## Tijdschema

| Min | Stap | Wat je doet en zegt |
|---|---|---|
| 0-1 | 1. Het probleem | "Een tool kijkt per bron naar een tijdvak van 5 minuten (Zeek: standaard 5 min, 15 poorten; bron staat in `DOCENT.md`). Past een scan in dat venster niet, dan is hij onzichtbaar." Zeg erbij dat dit een standaardwaarde is. |
| 1-3 | 2. Snelle scan als controle | `.\silklog.exe replay demo-scan.log uitvoer-les`. Het alarm voor `198.51.100.7` (100 poorten in 2 seconden) verschijnt direct. Punt: SilkLog is niet alleen voor trage scans; een gewone tool vangt dit ook. |
| 3-5 | 3. Replay van de trage scan | Dezelfde uitvoer toont ook `203.0.113.50`: "~8 tot 10 poorten in 6 tot 8 uur". Elk venster van 5 minuten bevat maar 1 poort; de drempel van 15 poorten per venster wordt dus nooit gehaald. Open `uitvoer-les\dashboard.html` in de browser (dubbelklik). Gebruik `$env:SILKLOG_SEED=7` voor elke keer dezelfde uitkomst. |
| 5-7 | 4. Vergelijkingstabel | `.\silklog.exe bench 21 4 2000000` (23 s; reservekopie klaar). Laat de tweede tabel zien: S3 (1 poort per uur) gemist/gemist/ongeveer 7-9 uur; S4 (1 per 6 uur) gemist/gemist/ongeveer 48-54 uur. Zeg erbij: de kolommen zeek-5min en psd-3s zijn mijn **nabouwsels**, niet de echte tools. Verwijs voor echte software naar `vergelijking\RESULTAAT.md` en lees voor wat daar staat. |
| 7-9 | 5. Docent kiest zelf | "Kies een aantal dagen, ruis per seconde en flood." Bijvoorbeeld `.\silklog.exe bench 10 50 5000000`. Waarschuwing vooraf: onder ongeveer 19 dagen staan S9 en S10 op "gemist" omdat de simulatie te kort is. SilkLog-tijden wisselen per run een paar uur (de seed werkt niet op `bench`); zeg dat hardop, het is eerlijker dan verbergen. |
| 9-10 | 6. Beperkingen-dia | Zie hieronder. |

Als de live uitvoer vastloopt: val terug op het reservebestand `bench-reserve.txt`.

## Dia: beperkingen (lees zelf voor)

1. De scenario's en de ruis zijn simulatie; de vergelijking met Zeek en psd gebruikt mijn nabouwsels.
2. De 5 minuten zijn een standaardwaarde; een beheerder kan het venster verhogen, tegen meer vals alarm en
   geheugen.
3. SilkLog is trager (ongeveer 2 miljoen regels/s) en gebruikt ongeveer 64 MB; de nabouwsels zijn sneller en kleiner.
4. Een eerste test op echte hardware (trage nmap op een eigen laptop, zie niveau 2 in `DOCENT.md`) heb ik hier
   nog niet over uren gedaan; de lab-uitkomsten staan in `lab\RESULTAAT.md`.
5. Een alarm betekent niet dat het een aanval is.
6. Alleen eigen apparaten scannen; geen schoolnetwerk zonder toestemming.

## Na afloop

Verwijder de demo-uitvoer (`Remove-Item -Recurse uitvoer-les`). Er is niets geinstalleerd, dus er hoeft niets
teruggedraaid te worden. Heeft de docent het zelf willen proberen: geef de zip met `DOCENT.md` en vul de
toestemmingsregel in.
