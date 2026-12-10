# Registra "YWH AutoHunter" en el Programador de tareas: cada 2 h mientras el PC esté encendido.
# Quitar:  Unregister-ScheduledTask -TaskName "YWH AutoHunter" -Confirm:$false
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$py  = "%LOCALAPPDATA%\Programs\Python\Python311\pythonw.exe"   # pythonw: sin ventana de consola
$act = New-ScheduledTaskAction -Execute $py -Argument "hunter.py run" -WorkingDirectory $dir
$trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 2)
$set = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Hours 6) -DontStopIfGoingOnBatteries -AllowStartIfOnBatteries -Hidden
Register-ScheduledTask -TaskName "YWH AutoHunter" -Action $act -Trigger $trg -Settings $set `
        -Description "Vigila programas nuevos de YesWeHack y lanza el pipeline" -Force | Out-Null
Get-ScheduledTask -TaskName "YWH AutoHunter" | Select-Object TaskName, State
