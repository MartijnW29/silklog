# SilkLog - installatie voor Windows
#
# Dit script zit ingebakken in silklog.exe. "silklog installeer" (menukeuze 1, of
# installeer.bat) schrijft het naar %TEMP%\silklog-installeer.ps1 en start het met
#   powershell -NoProfile -ExecutionPolicy Bypass -File <script> -Bron "<pad naar silklog.exe>"
# Zonder beheerdersrechten start het zichzelf opnieuw, met de UAC-vraag.
# Afsluitcode: 0 = gelukt, 1 = mislukt of geen beheerdersrechten gekregen.

param([string]$Bron)

$ErrorActionPreference = 'Stop'

if (-not $Bron) { $Bron = Join-Path $PSScriptRoot 'silklog.exe' }
$Bron = [IO.Path]::GetFullPath(($Bron -replace '^\\\\\?\\', ''))

$sidSysteem    = 'S-1-5-18'
$sidBeheerders = 'S-1-5-32-544'
# Alle rechten waarmee iemand iets kan aanmaken, wijzigen of weghalen (plus GENERIC_ALL/GENERIC_WRITE).
$schrijfMasker = 0x10000000 -bor 0x40000000 -bor [int][Security.AccessControl.FileSystemRights](
    'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, ' +
    'DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')

# --- Hulpfuncties --------------------------------------------------------------

function Stap($tekst)      { Write-Host ''; Write-Host "==> $tekst" -ForegroundColor Cyan }
function Klaar($tekst)     { Write-Host "    $tekst" -ForegroundColor Green }
function Waarschuw($tekst) { Write-Host "    $tekst" -ForegroundColor Yellow }

function Remove-TijdelijkScript {
    # Ruimt dit script op als silklog.exe het in %TEMP% heeft gezet.
    if (-not $PSCommandPath) { return }
    $map = [IO.Path]::GetFullPath((Split-Path -Parent $PSCommandPath)).TrimEnd('\')
    $tempMappen = @($env:TEMP, $env:TMP, [IO.Path]::GetTempPath()) | Where-Object { $_ } |
        ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') }
    if ($tempMappen -contains $map) {
        Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-Extern {
    # Start een gewoon Windows-programma en geeft afsluitcode en uitvoer terug.
    # (Windows PowerShell 5.1 maakt van elke stderr-regel anders een foutmelding.)
    param([string]$Programma, [string[]]$Argumenten = @())
    $vorige = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $uitvoer = & $Programma @Argumenten 2>&1 | ForEach-Object { "$_" } }
    finally { $ErrorActionPreference = $vorige }
    [PSCustomObject]@{ Code = $LASTEXITCODE; Tekst = (@($uitvoer) -join "`n").Trim() }
}

function Set-Rechten {
    param([string[]]$Argumenten)
    $r = Invoke-Extern 'icacls.exe' $Argumenten
    if ($r.Code -ne 0) { throw "Rechten instellen is mislukt (icacls $($Argumenten -join ' ')): $($r.Tekst)" }
}

function Test-AnderenKunnenSchrijven {
    # $true als iemand anders dan SYSTEM of Administrators in $Pad kan schrijven.
    param([string]$Pad)
    $acl = Get-Acl -LiteralPath $Pad
    foreach ($regel in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($regel.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        if ($regel.IdentityReference.Value -in @($sidSysteem, $sidBeheerders)) { continue }
        if (([int]$regel.FileSystemRights -band $schrijfMasker) -ne 0) { return $true }
    }
    return $false
}

function Test-VeiligeMap {
    # $true als $Pad een echte map is (geen koppeling), van Administrators of SYSTEM,
    # met eigen (niet geërfde) rechten waarbij alleen die twee mogen schrijven.
    param([string]$Pad)
    $item = Get-Item -LiteralPath $Pad -Force
    if (-not $item.PSIsContainer) { return $false }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    $acl = Get-Acl -LiteralPath $Pad
    if (-not $acl.AreAccessRulesProtected) { return $false }
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @($sidSysteem, $sidBeheerders)) { return $false }
    return -not (Test-AnderenKunnenSchrijven $Pad)
}

function Test-ZelfdeBestand {
    param([string]$A, [string]$B)
    if ([string]::Equals($A, $B, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    if (-not ((Test-Path -LiteralPath $A -PathType Leaf) -and (Test-Path -LiteralPath $B -PathType Leaf))) { return $false }
    # Vangt ook korte 8.3-namen (C:\PROGRA~1\...) af.
    $fso = New-Object -ComObject Scripting.FileSystemObject
    return [string]::Equals($fso.GetFile($A).ShortPath, $fso.GetFile($B).ShortPath, [StringComparison]::OrdinalIgnoreCase)
}

function Get-Voorouders {
    # Proces-ID's van dit script en de processen die het startten (zoals silklog.exe zelf).
    $ids = @()
    $id = $PID
    for ($i = 0; $i -lt 10 -and $id; $i++) {
        $ids += [int]$id
        $p = Get-CimInstance Win32_Process -Filter "ProcessId = $id" -ErrorAction SilentlyContinue
        if (-not $p) { break }
        $id = [int]$p.ParentProcessId
    }
    $ids
}

function Stop-SilkLogProcessen {
    # Wacht tot $Wachten seconden tot silklog.exe-processen uit $Map vanzelf stoppen,
    # en sluit de rest daarna af. Processen in $Behalve blijven ongemoeid.
    param([string]$Map, [int]$Wachten, [int[]]$Behalve = @())
    $voorvoegsel = $Map.TrimEnd('\') + '\'
    $tot = (Get-Date).AddSeconds($Wachten)
    while ($true) {
        $lijst = @(Get-CimInstance Win32_Process -Filter "Name = 'silklog.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -and
                $_.ExecutablePath.StartsWith($voorvoegsel, [StringComparison]::OrdinalIgnoreCase) -and
                ($Behalve -notcontains [int]$_.ProcessId) })
        if ($lijst.Count -eq 0) { return }
        if ((Get-Date) -ge $tot) { break }
        Start-Sleep -Milliseconds 500
    }
    foreach ($p in $lijst) {
        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop }
        catch { Invoke-Extern 'taskkill.exe' @('/F', '/PID', "$($p.ProcessId)") | Out-Null }
    }
    Start-Sleep -Seconds 1
}

function New-Snelkoppeling {
    param([string]$Pad, [string]$Doel, [string]$Argumenten, [int]$Venster, [string]$Omschrijving)
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($Pad)
    $lnk.TargetPath = $Doel
    $lnk.Arguments = $Argumenten
    $lnk.WorkingDirectory = Split-Path -Parent $Doel
    $lnk.WindowStyle = $Venster
    $lnk.IconLocation = "$Doel,0"
    $lnk.Description = $Omschrijving
    $lnk.Save()
}

# --- 1. Beheerdersrechten regelen -------------------------------------------
$identiteit = [Security.Principal.WindowsIdentity]::GetCurrent()
$isBeheerder = (New-Object Security.Principal.WindowsPrincipal($identiteit)).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isBeheerder) {
    Write-Host 'SilkLog installeren vraagt beheerdersrechten. Klik op "Ja" in het Windows-venster dat nu verschijnt.' -ForegroundColor Yellow
    $code = 1
    try {
        $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -PassThru -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Bron', "`"$Bron`"")
        $p.WaitForExit()
        $code = $p.ExitCode
    } catch {
        Write-Host ''
        Write-Host 'De installatie is niet gestart: er zijn geen beheerdersrechten gegeven.' -ForegroundColor Red
        Read-Host 'Druk op Enter om af te sluiten'
    }
    Remove-TijdelijkScript
    exit $code
}

# --- Vaste paden -------------------------------------------------------------
$programmaMap  = Join-Path $env:ProgramFiles 'SilkLog'
$exe           = Join-Path $programmaMap 'silklog.exe'
$dataMap       = Join-Path $env:ProgramData 'SilkLog'
$vaultMap      = Join-Path $dataMap 'vault'
$obsidianMap   = Join-Path $vaultMap '.obsidian'
$bewaarBestand = Join-Path $dataMap 'firewall-instellingen-voor-installatie.json'
$firewallLog   = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
$taakNaam      = 'SilkLog'
$bureaublad    = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'SilkLog dashboard.lnk'
$startmenu     = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'SilkLog.lnk'
$appsSleutel   = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SilkLog'
$dashboardUrl  = 'http://127.0.0.1:7455'
$resultaat     = 1

try {
    Write-Host ''
    Write-Host '  SilkLog installeren' -ForegroundColor White
    Write-Host '  ===================' -ForegroundColor White

    $vanafProgrammamap = Test-ZelfdeBestand $Bron $exe
    if (-not $vanafProgrammamap -and -not (Test-Path -LiteralPath $Bron -PathType Leaf)) {
        throw "silklog.exe is niet gevonden op $Bron. Pak eerst de hele zip uit en start SilkLog vanuit die map."
    }

    # --- 2. Oude versie stoppen (zodat bijwerken werkt) -----------------------
    Stap 'Eventuele oude versie stoppen'
    if (Get-ScheduledTask -TaskName $taakNaam -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $taakNaam -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $taakNaam -Confirm:$false
        Klaar 'Bestaande taak "SilkLog" gestopt en verwijderd.'
    } else {
        Klaar 'Geen oude versie gevonden.'
    }

    # --- 3. Programma plaatsen ------------------------------------------------
    Stap "Programma plaatsen in $programmaMap"
    if ($vanafProgrammamap) {
        Klaar 'SilkLog draait al vanuit de programmamap; kopiëren is niet nodig.'
    } else {
        New-Item -ItemType Directory -Path $programmaMap -Force | Out-Null
        # Een draaiende silklog.exe houdt het bestand vast. Het proces dat deze
        # installatie startte blijft ongemoeid.
        Stop-SilkLogProcessen -Map $programmaMap -Wachten 3 -Behalve (Get-Voorouders)
        $tot = (Get-Date).AddSeconds(10)
        while ($true) {
            try {
                Copy-Item -LiteralPath $Bron -Destination $exe -Force
                break
            } catch {
                if ((Get-Date) -ge $tot) {
                    throw "silklog.exe in $programmaMap is nog in gebruik en kon niet worden vervangen. Sluit open SilkLog-vensters en probeer het opnieuw."
                }
                Start-Sleep -Milliseconds 500
            }
        }
        $bronMap = Split-Path -Parent $Bron
        foreach ($extra in 'LICENSE', 'HANDLEIDING.md') {
            $pad = Join-Path $bronMap $extra
            if (Test-Path -LiteralPath $pad) {
                Copy-Item -LiteralPath $pad -Destination (Join-Path $programmaMap $extra) -Force
            }
        }
        Klaar 'silklog.exe geplaatst.'
    }
    Unblock-File -LiteralPath $exe

    # --- 4. Gegevensmap, afgeschermd ------------------------------------------
    # De taak draait als SYSTEM. Onder C:\ProgramData mag normaal iedere gebruiker
    # mappen en bestanden aanmaken; dan zou een gewone gebruiker koppelingen kunnen
    # neerzetten op plekken waar SYSTEM schrijft. Daarom: alleen SYSTEM en
    # Administrators schrijven, gewone gebruikers lezen.
    Stap "Gegevensmap klaarzetten en afschermen: $dataMap"
    if ((Test-Path -LiteralPath $dataMap) -and -not (Test-VeiligeMap $dataMap)) {
        $apart = '{0}-onbeveiligd-{1}' -f $dataMap, (Get-Date -Format 'yyyyMMdd-HHmmss')
        [IO.Directory]::Move($dataMap, $apart)
        Waarschuw "Er stond al een map $dataMap die niet door deze installer is afgeschermd."
        Waarschuw "Die is voor de zekerheid hernoemd naar $apart en wordt niet gebruikt. Je mag hem weggooien."
    }
    if (Test-Path -LiteralPath $dataMap) {
        Klaar 'Bestaande, afgeschermde map gevonden. Het geheugen van SilkLog blijft bewaard.'
    } else {
        # In één keer aanmaken mét de juiste rechten, zodat er geen moment is waarop
        # gewone gebruikers erin kunnen schrijven. SY en BA: volledig; BU: lezen en uitvoeren.
        # (Gelijk aan icacls /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX)
        $beveiliging = New-Object Security.AccessControl.DirectorySecurity
        $beveiliging.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
        if ([IO.Directory].GetMethod('CreateDirectory', [Type[]]@([string], [Security.AccessControl.DirectorySecurity]))) {
            [IO.Directory]::CreateDirectory($dataMap, $beveiliging) | Out-Null
        } else {
            [IO.FileSystemAclExtensions]::CreateDirectory($beveiliging, $dataMap) | Out-Null
        }
        Set-Rechten @($dataMap, '/setowner', '*S-1-5-32-544')
        Klaar 'Gemaakt. Alleen beheerders en het systeem mogen erin schrijven; gewone gebruikers mogen lezen.'
    }

    # --- 5. Huidige firewall-instellingen bewaren ------------------------------
    Stap 'Huidige firewall-loginstellingen bewaren'
    if (Test-Path -LiteralPath $bewaarBestand) {
        Klaar 'Al bewaard bij een eerdere installatie; dat bestand blijft ongewijzigd.'
    } else {
        $oud = Get-NetFirewallProfile | Select-Object Name, LogBlocked, LogAllowed, LogFileName, LogMaxSizeKilobytes |
            ForEach-Object {
                [PSCustomObject]@{
                    Name                = [string]$_.Name
                    LogBlocked          = [string]$_.LogBlocked
                    LogAllowed          = [string]$_.LogAllowed
                    LogFileName         = [string]$_.LogFileName
                    LogMaxSizeKilobytes = [uint64]$_.LogMaxSizeKilobytes
                }
            }
        ConvertTo-Json -InputObject @($oud) -Depth 3 | Set-Content -LiteralPath $bewaarBestand -Encoding UTF8
        Klaar "Opgeslagen in $bewaarBestand (wordt teruggezet bij verwijderen)."
    }

    # --- 6. Firewall-logging aanzetten ----------------------------------------
    Stap 'Windows Firewall-logging aanzetten (alle profielen)'
    Set-NetFirewallProfile -Profile Domain, Private, Public -LogBlocked True -LogAllowed True `
        -LogFileName '%systemroot%\system32\LogFiles\Firewall\pfirewall.log' -LogMaxSizeKilobytes 32767
    Klaar "De firewall schrijft nu naar $firewallLog"

    # --- 7. Eerste verwerking -------------------------------------------------
    Stap 'Het firewall-logboek een eerste keer verwerken'
    $r = Invoke-Extern $exe @('dienst', '--eenmalig')
    if ($r.Code -ne 0) {
        throw "silklog.exe dienst --eenmalig stopte met foutcode $($r.Code). $($r.Tekst)"
    }
    Klaar 'Geheugen, dashboard, alarmen.log en vault staan klaar.'

    # --- 8. Obsidian mag zijn eigen instellingen bewaren ----------------------
    # Alleen vault\.obsidian wordt schrijfbaar voor gewone gebruikers; SilkLog
    # schrijft daar zelf nooit in. Een bestaande, al schrijfbare .obsidian (van de
    # gebruiker) wordt niet aangeraakt.
    Stap 'Obsidian toestemming geven voor zijn instellingenmap'
    if (-not (Test-Path -LiteralPath $obsidianMap)) {
        New-Item -ItemType Directory -Path $obsidianMap -Force | Out-Null
    }
    $obsidianItem = Get-Item -LiteralPath $obsidianMap -Force
    if ($obsidianItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        Waarschuw "$obsidianMap is een koppeling naar een andere plek; die blijft voor de zekerheid ongewijzigd."
    } elseif (Test-AnderenKunnenSchrijven $obsidianMap) {
        Klaar 'Was al geregeld bij een eerdere installatie.'
    } else {
        Set-Rechten @($obsidianMap, '/grant', '*S-1-5-32-545:(OI)(CI)M')
        Klaar "Gewone gebruikers mogen alleen in $obsidianMap schrijven, voor de instellingen van Obsidian."
    }

    # --- 9. Geplande taak ------------------------------------------------------
    Stap 'Geplande taak "SilkLog" maken (start automatisch bij het opstarten)'
    $actie = New-ScheduledTaskAction -Execute "`"$exe`"" -Argument 'dienst' -WorkingDirectory $programmaMap
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $instellingen = New-ScheduledTaskSettingsSet `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $taakNaam -Action $actie -Trigger $trigger -Principal $principal `
        -Settings $instellingen -Force `
        -Description "SilkLog: onthoudt trage poortscans uit de Windows Firewall-log; live dashboard op $dashboardUrl" | Out-Null
    Klaar 'Taak gemaakt.'

    # --- 10. Snelkoppelingen ---------------------------------------------------
    Stap 'Snelkoppelingen maken'
    New-Snelkoppeling -Pad $bureaublad -Doel $exe -Argumenten 'dashboard' -Venster 7 -Omschrijving 'SilkLog dashboard'
    Klaar "Bureaublad: $bureaublad"
    New-Snelkoppeling -Pad $startmenu -Doel $exe -Argumenten '' -Venster 1 -Omschrijving 'SilkLog'
    Klaar "Startmenu : $startmenu"

    # --- 11. Vermelding in Instellingen > Apps --------------------------------
    Stap 'SilkLog toevoegen aan Instellingen > Apps'
    $versie = $null
    $r = Invoke-Extern $exe @('versie')
    if ($r.Code -eq 0 -and $r.Tekst -match '\d+(\.\d+)+') { $versie = $Matches[0] }
    $bytes = [double](Get-ChildItem -LiteralPath $programmaMap -File -Recurse | Measure-Object Length -Sum).Sum +
             [double](Get-ChildItem -LiteralPath $dataMap -File | Measure-Object Length -Sum).Sum
    New-Item -Path $appsSleutel -Force | Out-Null
    $tekstWaarden = [ordered]@{
        DisplayName     = 'SilkLog'
        Publisher       = 'Martijn Wening'
        DisplayIcon     = "$exe,0"
        InstallLocation = $programmaMap
        UninstallString = "`"$exe`" verwijder"
        InstallDate     = (Get-Date -Format 'yyyyMMdd')
    }
    if ($versie) { $tekstWaarden['DisplayVersion'] = $versie }
    foreach ($naam in $tekstWaarden.Keys) {
        New-ItemProperty -Path $appsSleutel -Name $naam -Value $tekstWaarden[$naam] -PropertyType String -Force | Out-Null
    }
    $getalWaarden = [ordered]@{
        NoModify      = 1
        NoRepair      = 1
        EstimatedSize = [int][Math]::Ceiling($bytes / 1KB)
    }
    foreach ($naam in $getalWaarden.Keys) {
        New-ItemProperty -Path $appsSleutel -Name $naam -Value $getalWaarden[$naam] -PropertyType DWord -Force | Out-Null
    }
    if ($versie) { Klaar "Toegevoegd (versie $versie)." } else { Klaar 'Toegevoegd (versienummer onbekend).' }

    # --- 12. Starten en dashboard openen --------------------------------------
    Stap 'SilkLog starten'
    Start-ScheduledTask -TaskName $taakNaam
    Klaar 'De taak draait.'

    Stap 'Dashboard openen'
    # Via de verkenner, zodat het dashboard (en de browser) als de gewone gebruiker
    # opent en niet met beheerdersrechten. Lukt dat niet, dan rechtstreeks.
    try {
        Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList "`"$bureaublad`""
    } catch {
        Start-Process -FilePath $exe -ArgumentList 'dashboard' -WindowStyle Minimized
    }
    Klaar "Het dashboard opent zo in je browser: $dashboardUrl"

    # --- 13. Samenvatting -------------------------------------------------------
    Write-Host ''
    Write-Host '  SilkLog is geïnstalleerd en draait.' -ForegroundColor Green
    Write-Host ''
    Write-Host "  Live dashboard : $dashboardUrl (alleen vanaf deze pc)"
    Write-Host '                   ook via "SilkLog dashboard" op het bureaublad'
    Write-Host '  Startmenu      : SilkLog (opent het menu)'
    Write-Host "  Obsidian-vault : $vaultMap"
    Write-Host "  Alarmen        : $(Join-Path $dataMap 'alarmen.log')"
    Write-Host '  Verwijderen    : Instellingen > Apps > SilkLog'
    Write-Host ''
    Write-Host '  Geen alarmen? Dat is normaal: SilkLog meldt alleen echte (trage) scans.'
    $handleiding = Join-Path $programmaMap 'HANDLEIDING.md'
    if (Test-Path -LiteralPath $handleiding) { Write-Host "  Meer uitleg: $handleiding" }
    Write-Host ''
    $resultaat = 0
} catch {
    Write-Host ''
    Write-Host '  Er ging iets mis tijdens de installatie:' -ForegroundColor Red
    Write-Host "  $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ''
    Write-Host '  Je kunt de installatie gewoon opnieuw starten; dat is veilig.' -ForegroundColor Yellow
    Write-Host ''
}

Read-Host 'Druk op Enter om af te sluiten'
Remove-TijdelijkScript
exit $resultaat
