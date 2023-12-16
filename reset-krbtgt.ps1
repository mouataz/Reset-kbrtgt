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
    If ($RpcPingResult -like "*effectu*" -or $RpcPingResult -like "*Completed*") {Return (New-Object -TypeName PSObject -Property @{'Success'=$true; 'Message'="$Hostname - RPC connectivity successful."})}
        
    # Check output of RPCPING for exceptions
    If ($RpcPingResult -like "*Exception 5*")    {Return (New-Object -TypeName PSObject -Property @{'Success'=$false; 'Message'="$Hostname - Access is denied. Ensure your credentials have the required rights on the target host."})}
    If ($RpcPingResult -like "*Exception 1722*") {Return (New-Object -TypeName PSObject -Property @{'Success'=$false; 'Message'="$Hostname - RPC server unavailable. Check firewall rules and name resolution for the target host."})}
    If ($RpcPingResult -like "*Exception*")      {Return (New-Object -TypeName PSObject -Property @{'Success'=$false; 'Message'="$Hostname - RPC to the target host failed for an unknown reason."})}
}


#==============================================================================================================
#PW generator
#==============================================================================================================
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

#==============================================================================================================

# Set the path of the script's working directory
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# Set log file name
$logFileName = "krbtgt-reset-Log.txt"
$logFilePath = Join-Path -Path $scriptDir -ChildPath $logFileName


# Function to write information to the log file
function Write-Log {
    param (
        [string]$message
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "$timestamp - $message"
    $logEntry | Out-File -Append -FilePath $logFilePath
}

Write-Log "Start of script."

#Variables to define the durations of the first and second reset
$RSKRBT1 = 29
$RSKRBT2 = 5

#[System.Environment]::SetEnvironmentVariable('RSKRBT1','29',[System.EnvironmentVariableTarget]::Machine)
#[System.Environment]::SetEnvironmentVariable('RSKRBT2','5',[System.EnvironmentVariableTarget]::Machine)
#$Env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")

# Get list of domain controllers
$domainControllers = Get-ADDomainController -Filter * | Select-Object Name,Hostname,Domain,Site

$TargetDomain = Get-AdDomain | Select Name,DNSRoot,NetBIOSName,DomainMode,PDCEmulator


# Browse list of domain controllers
foreach ($dc in $domainControllers) {
    Write-Log "Checking the domain controller $($dc.Name)"
    
    # Check replication status
    $replicationStatus = Get-ADReplicationPartnerMetadata -Target $dc.Name -Scope server
    if ($replicationStatus -ne $null -or ($domainControllers.Name).count -eq 1) {
        Write-Log "Replication with $($dc.Name) is OK."

        # Check RPC connectivity status

        $dc | Add-Member -MemberType NoteProperty -Name 'IsPdcEmulator' -Value ($dc.Hostname -eq $TargetDomain.PDCEmulator)
        $dc | Add-Member -MemberType NoteProperty -Name 'IsReachableViaRpc' -Value ((Test-RpcToHost $dc.Hostname).Success)

        If (!$dc.IsReachableViaRpc) {
              
            Write-Log -ForegroundColor Red 'FAILED'
            Write-Log "RPC connectivity with $($dc.Name) failed."
            Write-Log "End of script."
            exit
        
        } else {
            Write-Log "RPC connectivity with $($dc.Name) is OK."
            
            # Identify the master of the FSMO roles
            $fsmoRoleHolder = Get-ADDomain | Select-Object PDCEmulator
            $fsmoRole = $fsmoRoleHolder.PSObject.Properties | Where-Object { $dc.Hostname -eq $_.Value }
            
            if ($fsmoRole) {
                Write-Log "The domain controller $($dc.Name) is a FSMO master : $($fsmoRole.Name)"
                
                # Get date of last krbtgt account reset
                $krbtgtDT = Get-ADuser krbtgt -Properties PasswordLastSet | Select-Object PasswordLastSet
                $currentDate = Get-Date
                $interval = $currentDate - $krbtgtDT.PasswordLastSet

                
                if ($interval.TotalDays -gt $RSKRBT1 -or $interval.TotalDays -gt $RSKRBT2 -or $interval.TotalDays -eq $null) { 
                    Write-Log "The last reset of the krbtgt account on $($dc.Name) was more than 1 month ago."
                    
                    # Reset the krbtgt password on the FSMO role master
                    try {
                        Set-ADAccountPassword -Identity krbtgt -server $dc.Name -NewPassword (ConvertTo-SecureString ((New-CtmADComplexPassword 32).ToString()) -AsPlainText -Force) -Verbose
                        
                        Write-Log "Reset krbtgt password to $($dc.Name) successfully."
                    } catch {
                        Write-Log "Error resetting krbtgt password on $($dc.Name): $($_.Exception.Message)"
                    }
                } else {
                    Write-Log "krbtgt account reset to $($dc.Name), $($interval.TotalDays) days ago."
                }
            }

        }
     
    } else {
        Write-Log "Replication with $($dc.Name) failed."
        Write-Log "End of script."
        exit
    }
}

# Start replication with other domain controllers
$otherDCs = $domainControllers | Where-Object { $_.Name -ne $fsmoRoleHolder.$($fsmoRole.Name) }
foreach ($dc in $otherDCs) {
    Write-Log "Start replication from $($fsmoRoleHolder.$($fsmoRole.Name)) to $($dc.Name)"
    repadmin /syncall /A /e /P /d /q $($fsmoRoleHolder.$($fsmoRole.Name)) $($dc.Name)
    Write-Log "Forced replication to $($dc.Name) completed."
}

Write-Log "The script is finished."

# View log file contents
Get-Content -Path $logFilePath
