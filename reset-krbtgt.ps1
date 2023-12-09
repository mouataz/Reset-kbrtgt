#Test Branch DEV.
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


# Définir le chemin du répertoire de travail du script
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# Définir le nom du fichier journal
$logFileName = "ReplicationCheckLog.txt"
$logFilePath = Join-Path -Path $scriptDir -ChildPath $logFileName

# Fonction pour écrire des informations dans le fichier journal
function Write-Log {
    param (
        [string]$message
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "$timestamp - $message"
    $logEntry | Out-File -Append -FilePath $logFilePath
}

Write-Log "Début du script."

# Obtenir la liste des contrôleurs de domaine
$domainControllers = Get-ADDomainController -Filter * | Select-Object Name,Hostname,Domain,Site

$TargetDomain = Get-AdDomain | Select Name,DNSRoot,NetBIOSName,DomainMode,PDCEmulator

#Try {$RwDcs = Get-ADDomainController -Filter {IsReadOnly -eq $false} -Server $TargetDomain.PDCEmulator | Select Name,Hostname,Domain,Site}
#Catch {Throw $_}

# Parcourir la liste des contrôleurs de domaine
foreach ($dc in $domainControllers) {
    Write-Log "Vérification du contrôleur de domaine $($dc.Name)"
    
    # Vérifier l'état de la réplication
    $replicationStatus = Get-ADReplicationPartnerMetadata -Target $dc.Name -Scope server
    if ($replicationStatus -ne $null) {
        Write-Log "La réplication avec $($dc.Name) est en bon état."
        
        # Vérifier l'état de la connectivité RPC

        #ForEach ($DC in $RwDcs){
            #Write-Host '      Checking RPC connectivity to'$dc.Hostname'.....' -NoNewline
    
            #echo $dc
            $dc | Add-Member -MemberType NoteProperty -Name 'IsPdcEmulator' -Value ($dc.Hostname -eq $TargetDomain.PDCEmulator)
            $dc | Add-Member -MemberType NoteProperty -Name 'IsReachableViaRpc' -Value ((Test-RpcToHost $dc.Hostname).Success)
		#}
        #$rpcStatus = Test-ComputerSecureChannel -Server $dc.Name -Verbose
        If (!$dc.IsReachableViaRpc) {
              
            Write-Host -ForegroundColor Red 'FAILED'
            Write-Log "La connectivité RPC avec $($dc.Name) a échoué."
            Write-Log "Fin du script."
            exit
        
        } else {
            Write-Log "La connectivité RPC avec $($dc.Name) est en bon état."
            
            # Identifier le porteur des rôles FSMO
            $fsmoRoleHolder = Get-ADDomain | Select-Object DomainNamingMaster, InfrastructureMaster, PDCEmulator, RIDMaster, SchemaMaster
            $fsmoRole = $fsmoRoleHolder.PSObject.Properties | Where-Object { $dc.Hostname -eq $_.Value }
            #$fsmoRole = $fsmoRoleHolder.PSObject.Properties.value[0]
            echo $fsmoRole.Name
            echo ""
            Write-host "******************************"
            Write-host "La connectivité RPC avec $($dc.Name) est en bon état. test"
            Write-host "******************************"
            
            if ($fsmoRole) {
                Write-Log "Le contrôleur de domaine $($dc.Name) est le porteur des rôles FSMO : $($fsmoRole.Name)"
                Write-host "..............................."
                #Write-hos "Le contrôleur de domaine $($dc.Name) est le porteur des rôles FSMO : $($fsmoRole.Name[0])"
                #Write-host "..............................."
                
                # Obtenir la date de la dernière réinitialisation du compte krbtgt
                $krbtgtDT = Get-ADuser krbtgt -Properties PasswordLastSet | Select-Object PasswordLastSet
                $currentDate = Get-Date
                $interval = $currentDate - $krbtgtDT.PasswordLastSet

                
                if ($interval.TotalDays -gt 90) {  # Si la dernière réinitialisation date de plus de 90 jours
                    Write-Log "La dernière réinitialisation du compte krbtgt sur $($dc.Name) date de plus de 3 mois."
                    
                    # Réinitialiser le mot de passe krbtgt sur le porteur des rôles FSMO
                    try {
                        Reset-ADServiceAccountPassword -Identity krbtgt -Server $dc.Name -PassThru -Verbose
                        Write-Log "Réinitialisation du mot de passe krbtgt sur $($dc.Name) effectuée avec succès."
                    } catch {
                        Write-Log "Erreur lors de la réinitialisation du mot de passe krbtgt sur $($dc.Name): $($_.Exception.Message)"
                    }
                } else {
                    Write-Log "La dernière réinitialisation du compte krbtgt sur $($dc.Name) est récente."
                }
            }

        }
		
    } else {
        Write-Log "La réplication avec $($dc.Name) a échoué."
        Write-Log "Fin du script."
        exit
    }
}

# Lancer la réplication avec les autres contrôleurs de domaine
$otherDCs = $domainControllers | Where-Object { $_.Name -ne $fsmoRoleHolder.$($fsmoRole.Name) }
foreach ($dc in $otherDCs) {
    Write-Log "Lancer la réplication depuis $($fsmoRoleHolder.$($fsmoRole.Name)) vers $($dc.Name)"
    repadmin /syncall /A /e /P /d /q $($fsmoRoleHolder.$($fsmoRole.Name)) $($dc.Name)
    Write-Log "Réplication forcée vers $($dc.Name) terminée."
}

Write-Log "Le script est terminé."

# Afficher le contenu du fichier journal
Get-Content -Path $logFilePath

#fin du script
