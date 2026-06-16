Get-NetIPAddress | Out-File ..\reports\network_configuration.txt
Get-NetAdapter | Out-File -Append ..\reports\network_configuration.txt