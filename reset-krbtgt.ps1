function Test-RpcToHost{

    Param([string]$Hostname)

   

    Try {$RpcPingResult = rpcping.exe -s $Hostname -u 9 -a connect} # Attempt to RPCPING the target host

   

    # Check for RPCPING.exe command and execution errors

    Catch [System.Exception]

        {

        If ($Error.FullyQualifiedErrorId -eq 'CommandNotFoundException') {Write-host -ForegroundColor Red "The 'RPCPING.exe' utility is not available. Install it and/or add its location to the path and retry... exiting."; Exit}

        Write-host -ForegroundColor Red "An unknown error occurred when attempting to execute 'RPCPING.exe'... exiting."; Exit

        }

 

    # Check output of RPCPING for success

    If ($RpcPingResult -like "*Completed*") {Return (New-Object -TypeName PSObject -Property @{'Success'=$true; 'Message'="$Hostname - RPC connectivity successful."})}

       

    # Check output of RPCPING for exceptions

    If ($RpcPingResult -like "*Exception 5*")    {Return (New-Object -TypeName PSObject -Property @{'Success'=$false; 'Message'="$Hostname - Access is denied. Ensure your credentials have the required rights on the target host."})}

    If ($RpcPingResult -like "*Exception 1722*") {Return (New-Object -TypeName PSObject -Property @{'Success'=$false; 'Message'="$Hostname - RPC server unavailable. Check firewall rules and name resolution for the target host."})}

    If ($RpcPingResult -like "*Exception*")      {Return (New-Object -TypeName PSObject -Property @{'Success'=$false; 'Message'="$Hostname - RPC to the target host failed for an unknown reason."})}

}

 

function Confirm-CtmADPasswordIsComplex

    {

    Param(

    [Parameter(Mandatory=$true,ValueFromPipeline=$true)]

    [string]

    $Pw

    )

        Process

        {

        $CriteriaMet = 0

        If ($Pw -cmatch '[A-Z]') {$CriteriaMet++}

        If ($Pw -cmatch '[a-z]') {$CriteriaMet++}

        If ($Pw -match '\d') {$CriteriaMet++}

        If ($Pw -match '[\^~!@#$%^&*_+=`|\\(){}\[\]:;"''<>,.?/]') {$CriteriaMet++}

        If ($CriteriaMet -lt 3) {Return $false}

        If ($Pw.Length -lt 6) {Return $false}

        Return $true

        }

    }

 

function New-CtmADComplexPassword

    {

    Param(

        [Parameter(Mandatory=$false,ValueFromPipeline=$true)]

        [ValidateRange(6,127)]

        [Int]

        $PwLength=24

    )

    Process

        {

        $Iterations = 0

        Do

            {

            If ($Iterations -ge 20)

                {

                Write-Host "Password generation failed to meet complexity after $Iterations attempts, exiting."

                Return $null

                }

            $Iterations++

            $PWBytes = @()

            $RNG = New-Object System.Security.Cryptography.RNGCryptoServiceProvider

            Do

                {

                [byte[]]$Byte = [byte]1

                $RNG.GetBytes($Byte)

                If ($Byte[0] -lt 33 -or $Byte[0] -gt 126) { continue }

                $PWBytes += $Byte[0]

                }

            While

                ($PWBytes.Count -lt $PwLength)

 

            $Pw = ([char[]]$PWBytes) -join ''

            }

        Until

            (Confirm-CtmADPasswordIsComplex $Pw)

        Return $Pw

        }     

    }

 

# DÃ©finir le chemin du rÃ©pertoire de travail du script

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

 

# DÃ©finir le nom du fichier journal

$logFileName = "krbtgt-reset-Log.txt"

$logFilePath = Join-Path -Path $scriptDir -ChildPath $logFileName

 

# Fonction pour Ã©crire des informations dans le fichier journal

function Write-Log {

    param (

        [string]$message

    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    $logEntry = "$timestamp - $message"

    $logEntry | Out-File -Append -FilePath $logFilePath

}

 

Write-Log "DÃ©but du script."

 

# Obtenir la liste des contrÃ´leurs de domaine

$domainControllers = Get-ADDomainController -Filter * | Select-Object Name,Hostname,Domain,Site

 

$TargetDomain = Get-AdDomain | Select Name,DNSRoot,NetBIOSName,DomainMode,PDCEmulator

 

 

# Parcourir la liste des contrÃ´leurs de domaine

foreach ($dc in $domainControllers) {

    Write-Log "VÃ©rification du contrÃ´leur de domaine $($dc.Name)"

   

    # VÃ©rifier l'Ã©tat de la rÃ©plication

    $replicationStatus = Get-ADReplicationPartnerMetadata -Target $dc.Name -Scope server

    if ($replicationStatus -ne $null) {

        Write-Log "La rÃ©plication avec $($dc.Name) est en bon Ã©tat."

       

        # VÃ©rifier l'Ã©tat de la connectivitÃ© RPC

 

        $dc | Add-Member -MemberType NoteProperty -Name 'IsPdcEmulator' -Value ($dc.Hostname -eq $TargetDomain.PDCEmulator)

        $dc | Add-Member -MemberType NoteProperty -Name 'IsReachableViaRpc' -Value ((Test-RpcToHost $dc.Hostname).Success)

 

        If (!$dc.IsReachableViaRpc) {

             

            Write-Log -ForegroundColor Red 'FAILED'

            Write-Log "La connectivitÃ© RPC avec $($dc.Name) a Ã©chouÃ©."

            Write-Log "Fin du script."

            exit

       

        } else {

            Write-Log "La connectivitÃ© RPC avec $($dc.Name) est en bon Ã©tat."

           

            # Identifier le porteur des rÃ´les FSMO

            $fsmoRoleHolder = Get-ADDomain | Select-Object DomainNamingMaster, InfrastructureMaster, PDCEmulator, RIDMaster, SchemaMaster

            $fsmoRole = $fsmoRoleHolder.PSObject.Properties | Where-Object { $dc.Hostname -eq $_.Value }

           

            if ($fsmoRole) {

                Write-Log "Le contrÃ´leur de domaine $($dc.Name) est le porteur des rÃ´les FSMO : $($fsmoRole.Name)"

               

                # Obtenir la date de la derniÃ¨re rÃ©initialisation du compte krbtgt

                $krbtgtDT = Get-ADuser krbtgt -Properties PasswordLastSet | Select-Object PasswordLastSet

                $currentDate = Get-Date

                $interval = $currentDate - $krbtgtDT.PasswordLastSet

               

                if ($interval.TotalDays -gt 0.01) {  # Si la derniÃ¨re rÃ©initialisation date de plus de 90 jours

                    Write-Log "La derniÃ¨re réinitialisation du compte krbtgt sur $($dc.Name) date de plus de 3 mois."

                   

                    # RÃ©initialiser le mot de passe krbtgt sur le porteur des rÃ´les FSMO

                    try {

                        Set-ADAccountPassword -Identity krbtgt -server $dc.Name -NewPassword (ConvertTo-SecureString ((New-CtmADComplexPassword 32).ToString()) -AsPlainText -Force) -Verbose

                        Write-Log "RÃ©initialisation du mot de passe krbtgt sur $($dc.Name) effectuÃ©e avec succÃ¨s."

                    } catch {

                        Write-Log "Erreur lors de la rÃ©initialisation du mot de passe krbtgt sur $($dc.Name): $($_.Exception.Message)"

                    }

                } else {

                    Write-Log "Compte krbtgt rÃ©initialisÃ© sur $($dc.Name) il y a $($interval.TotalDays) Jours."

                }

            }

 

        }

       

    } else {

        Write-Log "La rÃ©plication avec $($dc.Name) a Ã©chouÃ©."

        Write-Log "Fin du script."

        exit

    }

}

 

# Lancer la rÃ©plication avec les autres contrÃ´leurs de domaine

$otherDCs = $domainControllers | Where-Object { $_.Name -ne $fsmoRoleHolder.$($fsmoRole.Name) }

foreach ($dc in $otherDCs) {

    Write-Log "Lancer la rÃ©plication depuis $($fsmoRoleHolder.$($fsmoRole.Name)) vers $($dc.Name)"

    repadmin /syncall /A /e /P /d /q $($fsmoRoleHolder.$($fsmoRole.Name)) $($dc.Name)

    Write-Log "RÃ©plication forcÃ©e vers $($dc.Name) terminÃ©e."

}

 

Write-Log "Le script est terminÃ©."

 

# Afficher le contenu du fichier journal

Get-Content -Path $logFilePath 
