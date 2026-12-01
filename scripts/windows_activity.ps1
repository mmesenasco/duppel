<#
Record Windows events for a scripted sequence of steps on a throwaway Windows host (a GitHub
Actions runner), for `duppel import windows-runner`.

    pwsh scripts/windows_activity.ps1 -Out <dir>

Turns on full auditing, command lines in process creation events, PowerShell script block logging
and Sysmon (with the small configuration below), then runs each step and records its UTC start and
end in timeline.jsonl. Steps use only built-in tools; each simulates one ATT&CK technique the way
an administrator or an intruder would type it, and undoes itself. Finally exports Security, System,
Sysmon and PowerShell events since the first step as XML, one event per line, and the OS facts.
Run it only on a disposable machine: it creates and deletes a local administrator.
#>
param([string]$Out = "windows-out")

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path "$Out/channels" | Out-Null
$Out = (Resolve-Path $Out).Path

# --- OS facts ---------------------------------------------------------------------------------
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
@{
    product      = $cv.ProductName
    edition      = $cv.EditionID
    display      = $cv.DisplayVersion
    build        = "$($cv.CurrentBuild).$($cv.UBR)"
    image        = $env:ImageOS
    imageVersion = $env:ImageVersion
} | ConvertTo-Json | Set-Content -Encoding utf8 "$Out/os.json"

# --- logging ----------------------------------------------------------------------------------
auditpol /set /category:* /success:enable /failure:enable | Out-Null
reg add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null
$sbl = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Force -Path $sbl | Out-Null
Set-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1

$sysmonConfig = @'
<Sysmon schemaversion="4.50">
  <HashAlgorithms>sha256</HashAlgorithms>
  <EventFiltering>
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude" />
      <NetworkConnect onmatch="exclude" />
      <DnsQuery onmatch="exclude" />
      <FileCreate onmatch="include"><TargetFilename condition="contains">duppel</TargetFilename></FileCreate>
      <RegistryEvent onmatch="include">
        <TargetObject condition="contains">duppel</TargetObject>
        <TargetObject condition="contains">\CurrentVersion\Run</TargetObject>
      </RegistryEvent>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
'@
Set-Content -Encoding ascii "$env:TEMP\sysmon.xml" $sysmonConfig
Invoke-WebRequest -UseBasicParsing https://download.sysinternals.com/files/Sysmon.zip -OutFile "$env:TEMP\Sysmon.zip"
Expand-Archive -Force "$env:TEMP\Sysmon.zip" "$env:TEMP\sysmon"
& "$env:TEMP\sysmon\Sysmon64.exe" -accepteula -i "$env:TEMP\sysmon.xml" | Out-Null
(Get-Item "$env:TEMP\sysmon\Sysmon64.exe").VersionInfo.FileVersion | Set-Content "$Out/sysmon.version"
Start-Sleep -Seconds 10

# --- steps ------------------------------------------------------------------------------------
$timeline = "$Out/timeline.jsonl"
Set-Content -Path $timeline -Value $null
$user = 'duppel_user'
# 14 characters: a longer password makes net user stop and ask for confirmation
$password = 'Dp-' + [guid]::NewGuid().ToString('N').Substring(0, 10) + '!'

function Step([string]$Name, [hashtable]$Labels, [scriptblock]$Body) {
    $start = [DateTime]::UtcNow
    "=== $Name" | Add-Content -Path "$Out/steps.log"
    try { & $Body *>&1 | Out-String | Add-Content -Path "$Out/steps.log" } catch { "ERROR $_" | Add-Content -Path "$Out/steps.log" }
    Start-Sleep -Seconds 2   # let audit and Sysmon events land inside the window
    $end = [DateTime]::UtcNow
    @{ step = $Name; start = $start.ToString('o'); end = $end.ToString('o'); labels = $Labels } |
        ConvertTo-Json -Compress | Add-Content -Path $timeline
    Write-Host "$Name done"
    Start-Sleep -Seconds 3
}

$first = [DateTime]::UtcNow
Step 'baseline' @{ truth = 'unknown' } { Start-Sleep -Seconds 20 }
Step 'account-discovery' @{ simulation = 'T1087.001'; tactic = 'discovery' } {
    net user; net localgroup administrators; whoami /all; Get-LocalUser | Out-Null
}
Step 'system-discovery' @{ simulation = 'T1082,T1016'; tactic = 'discovery' } {
    systeminfo; ipconfig /all; arp -a; Get-CimInstance Win32_OperatingSystem | Out-Null
}
Step 'create-local-account' @{ simulation = 'T1136.001'; tactic = 'persistence' } {
    net user $user $password /add
    net user $user
}
Step 'add-to-administrators' @{ simulation = 'T1098'; tactic = 'privilege-escalation' } {
    net localgroup administrators $user /add
}
# LogonUser asks the local security authority directly: one audited logon per attempt
# (net use would reuse the first failed session)
Add-Type -Namespace Duppel -Name Logon -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out IntPtr token);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
'@
function Try-Logon([string]$Password) {
    $token = [IntPtr]::Zero
    if ([Duppel.Logon]::LogonUser($user, '.', $Password, 3, 0, [ref]$token)) { [void][Duppel.Logon]::CloseHandle($token); 'logon ok' } else { 'logon failed' }
}
Step 'failed-logons' @{ simulation = 'T1110.001'; tactic = 'credential-access' } {
    1..10 | ForEach-Object { Try-Logon "wrong-password-$_"; Start-Sleep -Milliseconds 200 }
    Try-Logon $password
}
Step 'scheduled-task' @{ simulation = 'T1053.005'; tactic = 'persistence' } {
    schtasks /create /tn DuppelTask /tr 'cmd.exe /c echo duppel' /sc once /st 23:59 /f
    schtasks /run /tn DuppelTask; Start-Sleep -Seconds 2; schtasks /delete /tn DuppelTask /f
}
Step 'service-install' @{ simulation = 'T1543.003'; tactic = 'persistence' } {
    sc.exe create DuppelSvc binPath= 'cmd.exe /c echo duppel' start= demand; sc.exe delete DuppelSvc
}
Step 'encoded-powershell' @{ simulation = 'T1059.001,T1027'; tactic = 'execution' } {
    $code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output duppel; Get-Process | Select-Object -First 1'))
    powershell.exe -NoProfile -EncodedCommand $code
}
Step 'run-key' @{ simulation = 'T1547.001'; tactic = 'persistence' } {
    reg add 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v Duppel /d 'cmd.exe /c echo duppel' /f
    reg delete 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run' /v Duppel /f
}
Step 'web-download' @{ simulation = 'T1105'; tactic = 'command-and-control' } {
    New-Item -ItemType Directory -Force C:\duppel | Out-Null
    Invoke-WebRequest -UseBasicParsing https://example.com -OutFile C:\duppel\duppel-download.html
    Resolve-DnsName example.org | Out-Null
    Remove-Item -Recurse -Force C:\duppel
}
Step 'clear-application-log' @{ simulation = 'T1070.001'; tactic = 'defense-evasion' } {
    wevtutil cl Application
}
Step 'delete-local-account' @{ simulation = 'T1531'; tactic = 'impact' } {
    net localgroup administrators $user /delete; net user $user /delete
}

auditpol /get /category:"Account Management" | Add-Content -Path "$Out/steps.log"

# --- export -----------------------------------------------------------------------------------
$since = $first.AddSeconds(-1).ToString('o')
$channels = @{
    security   = 'Security'
    system     = 'System'
    sysmon     = 'Microsoft-Windows-Sysmon/Operational'
    powershell = 'Microsoft-Windows-PowerShell/Operational'
}
$utf8 = [Text.UTF8Encoding]::new($false)
foreach ($key in $channels.Keys) {
    $xpath = "*[System[TimeCreated[@SystemTime>='$since']]]"
    $events = @(Get-WinEvent -LogName $channels[$key] -FilterXPath $xpath -Oldest -ErrorAction SilentlyContinue)
    $lines = $events | ForEach-Object { ($_.ToXml() -replace "`r?`n", '') }
    [IO.File]::WriteAllLines("$Out/channels/$key.xml", [string[]]$lines, $utf8)
    Write-Host "$key : $($events.Count) events"
}

# failed logons and the like leave a non-zero $LASTEXITCODE on purpose; the export succeeded
exit 0
