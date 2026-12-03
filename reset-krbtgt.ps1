#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Réinitialisation planifiée et contrôlée du mot de passe du compte krbtgt (cycle en deux resets).

.DESCRIPTION
    Cycle géré par le script :
      1. Reset n°1 quand le mot de passe krbtgt a plus de -FirstResetAgeDays jours.
      2. Reset n°2 quand le reset n°1 a été fait par ce script et date d'au moins -SecondResetDelayHours heures.
    Le compte krbtgt garde un historique de 2 mots de passe : il faut donc deux resets pour invalider
    les anciennes clés. Microsoft impose d'attendre au moins la durée de vie max d'un ticket
    (10 h par défaut) entre les deux resets.

    Avant chaque reset : vérification RPC + santé de réplication sur tous les DC inscriptibles.
    Après chaque reset : réplication de l'objet krbtgt seul (Sync-ADObject) depuis le PDC vers chaque DC,
    puis vérification que chaque DC voit bien la nouvelle date PasswordLastSet.

    Les RODC sont exclus : ils ont leur propre compte krbtgt_XXXXX.

.PARAMETER FirstResetAgeDays
    Âge minimal (jours) du mot de passe krbtgt avant de lancer le reset n°1. Défaut : 29.

.PARAMETER SecondResetDelayHours
    Délai (heures) entre le reset n°1 et le reset n°2. Minimum 10 (durée de vie par défaut d'un TGT).
    Si la stratégie Kerberos du domaine a été allongée, augmenter cette valeur. Défaut : 120 (5 jours).

.PARAMETER Force
    Lance le prochain reset du cycle sans tenir compte de l'âge du mot de passe
    (le délai minimal entre reset n°1 et n°2 reste appliqué).

.EXAMPLE
    .\reset-krbtgt.ps1 -WhatIf
    Simulation : contrôles complets, aucun reset.

.EXAMPLE
    .\reset-krbtgt.ps1 -FirstResetAgeDays 29 -SecondResetDelayHours 120
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateRange(1, 3650)]
    [int]$FirstResetAgeDays = 29,

    [ValidateRange(10, 8760)]
    [int]$SecondResetDelayHours = 120,

    [string]$LogPath,

    [string]$StatePath,

    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --------------------------------------------------------------------------------------------
# Chemins (fonctionne aussi si le script est lancé hors fichier, ex. copié dans une console)
# --------------------------------------------------------------------------------------------
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $LogPath)   { $LogPath   = Join-Path $scriptDir 'krbtgt-reset-Log.txt' }
if (-not $StatePath) { $StatePath = Join-Path $scriptDir 'krbtgt-reset-State.json' }

# --------------------------------------------------------------------------------------------
# Journalisation : fichier + console, avec niveau
# --------------------------------------------------------------------------------------------
function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK')][string]$Level = 'INFO'
    )
    $entry = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -Path $LogPath -Value $entry -Encoding UTF8
    $color = switch ($Level) { 'ERROR' { 'Red' } 'WARN' { 'Yellow' } 'OK' { 'Green' } default { 'Gray' } }
    Write-Host $entry -ForegroundColor $color
}

function Stop-Script {
    param([string]$Reason, [int]$Code = 1)
    Write-Log $Reason -Level ERROR
    Write-Log "Fin du script (code $Code)."
    exit $Code
}

# --------------------------------------------------------------------------------------------
# Test RPC via rpcping.exe
# --------------------------------------------------------------------------------------------
function Test-RpcToHost {
    param([Parameter(Mandatory)][string]$Hostname)

    if (-not (Get-Command rpcping.exe -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ Success = $false; Message = "rpcping.exe introuvable dans le PATH." }
    }

    # En PS 5.1, stderr d'un exe natif + ErrorActionPreference=Stop lèverait une exception : on l'assouplit localement
    $ErrorActionPreference = 'Continue'
    $output = (& rpcping.exe -s $Hostname -u 9 -a connect 2>&1 | Out-String)

    # Sortie FR ("effectué") ou EN ("Completed")
    if ($output -match 'effectu|Completed') {
        return [pscustomobject]@{ Success = $true;  Message = "$Hostname - connectivité RPC OK." }
    }
    if ($output -match 'Exception 5\b')    { $msg = 'accès refusé (droits insuffisants sur la cible).' }
    elseif ($output -match 'Exception 1722') { $msg = 'serveur RPC indisponible (pare-feu / résolution DNS).' }
    else { $msg = "échec RPC non identifié. Sortie : $($output.Trim())" }
    return [pscustomobject]@{ Success = $false; Message = "$Hostname - $msg" }
}

# --------------------------------------------------------------------------------------------
# Générateur de mot de passe (compatible Windows PowerShell 5.1 et PowerShell 7)
# Note : pour krbtgt, AD génère de toute façon son propre mot de passe fort,
# indépendamment de la valeur fournie. On fournit quand même une valeur aléatoire robuste.
# --------------------------------------------------------------------------------------------
function New-RandomPassword {
    param([ValidateRange(16, 127)][int]$Length = 32)

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        do {
            $chars = New-Object System.Collections.Generic.List[char]
            $buffer = New-Object byte[] 1
            while ($chars.Count -lt $Length) {
                $rng.GetBytes($buffer)
                # ASCII imprimable 33..126 ; rejet du reste (pas de biais)
                if ($buffer[0] -ge 33 -and $buffer[0] -le 126) { $chars.Add([char]$buffer[0]) }
            }
            $pw = -join $chars
        } until (
            ($pw -cmatch '[A-Z]') -and ($pw -cmatch '[a-z]') -and ($pw -match '\d') -and ($pw -match '[^A-Za-z0-9]')
        )
        return $pw
    }
    finally { $rng.Dispose() }
}

# --------------------------------------------------------------------------------------------
# État du cycle (reset n°1 / n°2)
# --------------------------------------------------------------------------------------------
function Get-ResetState {
    if (Test-Path $StatePath) {
        try { return Get-Content $StatePath -Raw | ConvertFrom-Json }
        catch { Write-Log "Fichier d'état illisible ($StatePath), il sera ignoré." -Level WARN }
    }
    return $null
}

function Save-ResetState {
    param([int]$Stage, [datetime]$PasswordLastSet)
    [pscustomobject]@{
        Stage           = $Stage
        PasswordLastSet = $PasswordLastSet.ToUniversalTime().ToString('o')
        Domain          = $domain.DNSRoot
        SavedAt         = (Get-Date).ToUniversalTime().ToString('o')
    } | ConvertTo-Json | Set-Content -Path $StatePath -Encoding UTF8
}

# --------------------------------------------------------------------------------------------
# Vérification de la réplication de l'objet krbtgt sur tous les DC
# --------------------------------------------------------------------------------------------
function Sync-KrbtgtToAllDCs {
    param([datetime]$ExpectedPwdLastSet)

    $allOk = $true
    foreach ($dc in $writableDCs | Where-Object { $_.HostName -ne $pdc }) {
        try {
            Sync-ADObject -Object $krbtgt.DistinguishedName -Source $pdc -Destination $dc.HostName
            $seen = (Get-ADUser -Identity $krbtgt.DistinguishedName -Server $dc.HostName -Properties PasswordLastSet).PasswordLastSet
            if ($seen -eq $ExpectedPwdLastSet) {
                Write-Log "$($dc.HostName) : nouvelle clé krbtgt répliquée (PasswordLastSet = $seen)." -Level OK
            } else {
                Write-Log "$($dc.HostName) : PasswordLastSet = $seen, attendu $ExpectedPwdLastSet." -Level ERROR
                $allOk = $false
            }
        } catch {
            Write-Log "$($dc.HostName) : échec de réplication de krbtgt : $($_.Exception.Message)" -Level ERROR
            $allOk = $false
        }
    }
    return $allOk
}

# ============================================================================================
# Début
# ============================================================================================
Write-Log "Début du script. Paramètres : FirstResetAgeDays=$FirstResetAgeDays, SecondResetDelayHours=$SecondResetDelayHours, Force=$Force, WhatIf=$WhatIfPreference"

try {
    $domain = Get-ADDomain
    $pdc    = $domain.PDCEmulator
    $writableDCs = @(Get-ADDomainController -Filter * -Server $pdc | Where-Object { -not $_.IsReadOnly })
    $krbtgt = Get-ADUser -Identity krbtgt -Server $pdc -Properties PasswordLastSet
} catch {
    Stop-Script "Impossible d'interroger l'AD : $($_.Exception.Message)"
}

Write-Log "Domaine $($domain.DNSRoot) - PDC : $pdc - DC inscriptibles : $(($writableDCs.HostName) -join ', ')"

# --------------------------------------------------------------------------------------------
# 1. Pré-contrôles : RPC + santé de réplication sur chaque DC inscriptible
# --------------------------------------------------------------------------------------------
foreach ($dc in $writableDCs) {
    $rpc = Test-RpcToHost -Hostname $dc.HostName
    if (-not $rpc.Success) { Stop-Script "Pré-contrôle RPC KO : $($rpc.Message)" }
    Write-Log $rpc.Message -Level OK

    if ($writableDCs.Count -gt 1) {
        try {
            $partners = @(Get-ADReplicationPartnerMetadata -Target $dc.HostName -Scope Server -Partition $domain.DistinguishedName)
        } catch {
            Stop-Script "$($dc.HostName) : lecture des métadonnées de réplication impossible : $($_.Exception.Message)"
        }
        if ($partners.Count -eq 0) { Stop-Script "$($dc.HostName) : aucun partenaire de réplication trouvé." }

        $failed = @($partners | Where-Object { $_.LastReplicationResult -ne 0 })
        if ($failed.Count -gt 0) {
            $detail = ($failed | ForEach-Object { "$($_.Partner) (code $($_.LastReplicationResult))" }) -join '; '
            Stop-Script "$($dc.HostName) : réplication en erreur avec : $detail"
        }
        Write-Log "$($dc.HostName) : réplication du domaine OK ($($partners.Count) partenaire(s))." -Level OK
    }
}

# --------------------------------------------------------------------------------------------
# 2. Décision : quel reset (n°1, n°2 ou rien) ?
# --------------------------------------------------------------------------------------------
$now = Get-Date
if ($null -eq $krbtgt.PasswordLastSet) {
    $ageHours = [double]::MaxValue
    Write-Log "PasswordLastSet de krbtgt vide : le mot de passe est considéré comme jamais changé." -Level WARN
} else {
    $ageHours = ($now - $krbtgt.PasswordLastSet).TotalHours
    Write-Log ("Dernier reset krbtgt : {0} (il y a {1:N1} jours)." -f $krbtgt.PasswordLastSet, ($ageHours / 24))
}

$state = Get-ResetState
$stateIsCurrent = $false
if ($state -and $state.Domain -eq $domain.DNSRoot -and $krbtgt.PasswordLastSet) {
    # L'état n'est valable que si personne n'a changé le mot de passe depuis (reset manuel, autre outil...)
    $stateIsCurrent = ([datetime]$state.PasswordLastSet).ToUniversalTime() -eq $krbtgt.PasswordLastSet.ToUniversalTime()
}

$nextStage = 0
if ($stateIsCurrent -and $state.Stage -eq 1) {
    if ($ageHours -ge $SecondResetDelayHours) {
        $nextStage = 2
    } else {
        Write-Log ("Reset n°1 fait il y a {0:N1} h ; reset n°2 prévu après {1} h. Rien à faire." -f $ageHours, $SecondResetDelayHours)
    }
} elseif ($Force -or $ageHours -ge ($FirstResetAgeDays * 24)) {
    # Garde-fou (même avec -Force) : jamais deux resets plus rapprochés que -SecondResetDelayHours
    if ($ageHours -lt $SecondResetDelayHours) {
        Write-Log ("Dernier reset il y a {0:N1} h seulement (< {1} h) : par prudence, pas de reset." -f $ageHours, $SecondResetDelayHours) -Level WARN
    } else {
        $nextStage = 1
    }
} else {
    Write-Log "Mot de passe krbtgt de moins de $FirstResetAgeDays jours. Rien à faire."
}

if ($nextStage -eq 0) {
    Write-Log "Fin du script (code 0)."
    exit 0
}

# --------------------------------------------------------------------------------------------
# 3. Reset sur le PDC puis réplication ciblée et vérification
# --------------------------------------------------------------------------------------------
if (-not $PSCmdlet.ShouldProcess("krbtgt ($($domain.DNSRoot)) sur $pdc", "Reset n°$nextStage du mot de passe")) {
    Write-Log "Simulation (-WhatIf) : reset n°$nextStage non exécuté."
    Write-Log "Fin du script (code 0)."
    exit 0
}

try {
    $securePw = ConvertTo-SecureString (New-RandomPassword -Length 32) -AsPlainText -Force
    Set-ADAccountPassword -Identity $krbtgt.DistinguishedName -Server $pdc -Reset -NewPassword $securePw -Confirm:$false
    $securePw.Dispose()
    $newPwdLastSet = (Get-ADUser -Identity $krbtgt.DistinguishedName -Server $pdc -Properties PasswordLastSet).PasswordLastSet
    Write-Log "Reset n°$nextStage effectué sur $pdc (PasswordLastSet = $newPwdLastSet)." -Level OK
} catch {
    Stop-Script "Échec du reset n°$nextStage sur $pdc : $($_.Exception.Message)"
}

# Après le reset n°2 le cycle est terminé : on enregistre l'étape 2, le prochain passage repartira sur un reset n°1
Save-ResetState -Stage $nextStage -PasswordLastSet $newPwdLastSet

if (-not (Sync-KrbtgtToAllDCs -ExpectedPwdLastSet $newPwdLastSet)) {
    Stop-Script "La nouvelle clé krbtgt n'est pas présente sur tous les DC. Vérifier la réplication AVANT le prochain reset." -Code 2
}

if ($nextStage -eq 1) {
    Write-Log ("Reset n°2 à lancer à partir du {0}." -f $newPwdLastSet.AddHours($SecondResetDelayHours))
} else {
    Write-Log "Cycle terminé : les deux anciennes clés krbtgt sont invalidées."
}
Write-Log "Fin du script (code 0)."
exit 0
