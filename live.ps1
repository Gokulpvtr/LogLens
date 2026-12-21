# Run in PowerShell as Administrator. Press Ctrl+C to stop.
$out = Join-Path $PSScriptRoot 'live-events.csv'
while ($true) {
  Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624,4625,4688,4720,4724,4726,4728,4732,4740,4698,4719,1102 } -MaxEvents 2000 |
    Select-Object @{n='TimeCreated';e={$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}}, Id, MachineName, Message |
    Export-Csv "$out.tmp" -NoTypeInformation -Encoding UTF8
  Move-Item "$out.tmp" $out -Force
  Write-Host "Updated $(Get-Date -Format T)"
  Start-Sleep -Seconds 10
}
