# ==============================================================
# WINFOR v0.1
# ==============================================================

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# --- AUTO-ELEVACIÓN ---
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    $arguments = "& '" + $myinvocation.mycommand.definition + "'"
    Start-Process powershell -Verb runAs -ArgumentList $arguments
    break
}

# --- FUNCIONES DE SOPORTE ---
function Escribir-Log($caja, $texto, $color = "White") {
    $caja.SelectionStart = $caja.TextLength
    $caja.SelectionLength = 0
    $caja.SelectionColor = [System.Drawing.Color]::FromName($color)
    $caja.AppendText($texto + "`n")
    $caja.SelectionColor = $caja.ForeColor
    $caja.ScrollToCaret()
}

# ==============================================================
# Windows Defender
# ==============================================================
function Auditar-Defender($txtOut) {
    Escribir-Log $txtOut "[1] ESTADO DEL ANTIVIRUS WINDOWS DEFENDER" "Cyan"
    try {
        $status = Get-MpComputerStatus

        # Consulta directa al registro para cloud y muestras
        $regPath  = "HKLM:\SOFTWARE\Microsoft\Windows Defender\Spynet"
        $cloudReg  = Get-ItemProperty -Path $regPath -Name "SpyNetReporting"      -ErrorAction SilentlyContinue
        $sampleReg = Get-ItemProperty -Path $regPath -Name "SubmitSamplesConsent" -ErrorAction SilentlyContinue

        $cloudActual  = if ($cloudReg.SpyNetReporting  -ge 1)                                        { $true } else { $status.IsCloudProtectionEnabled }
        $sampleActual = if ($sampleReg.SubmitSamplesConsent -eq 1 -or $sampleReg.SubmitSamplesConsent -eq 3) { $true } else { $status.IsConfigurationSampleSubmissionEnabled }

        # --- Estado principal ---
        $realTime = $status.RealTimeProtectionEnabled
        if (-not $realTime) {
            Escribir-Log $txtOut " - Proteccion en tiempo real : DESACTIVADO" "Red"
        } else {
            Escribir-Log $txtOut " - Proteccion en tiempo real : ACTIVO" "Green"
        }

        # --- Sub-estados detallados ---
        # Protección en la nube
        if ($cloudActual) {
            Escribir-Log $txtOut "   > Proteccion en la nube   : ACTIVO" "Green"
        } else {
            Escribir-Log $txtOut "   > Proteccion en la nube   : DESACTIVADO [!]" "Yellow"
        }

        # Envío de muestras
        if ($sampleActual) {
            Escribir-Log $txtOut "   > Envio de muestras       : ACTIVO" "Green"
        } else {
            Escribir-Log $txtOut "   > Envio de muestras       : DESACTIVADO [!]" "Yellow"
        }

        # Protección contra alteraciones (Tamper Protection)
        if ($status.IsTamperProtected) {
            Escribir-Log $txtOut "   > Tamper Protection       : ACTIVO" "Green"
        } else {
            Escribir-Log $txtOut "   > Tamper Protection       : DESACTIVADO [!]" "Yellow"
        }

        # Protección de comportamiento
        if ($status.BehaviorMonitorEnabled) {
            Escribir-Log $txtOut "   > Monitor de comportamiento: ACTIVO" "Green"
        } else {
            Escribir-Log $txtOut "   > Monitor de comportamiento: DESACTIVADO [!]" "Yellow"
        }

        # Protección de acceso a carpetas (Ransomware)
        $pref = Get-MpPreference
        if ($pref.EnableControlledFolderAccess -eq 1) {
            Escribir-Log $txtOut "   > Protec. carpetas (Ransom): ACTIVO" "Green"
        } else {
            Escribir-Log $txtOut "   > Protec. carpetas (Ransom): DESACTIVADO [!]" "Yellow"
        }

        # Protección de red
        if ($pref.EnableNetworkProtection -eq 1) {
            Escribir-Log $txtOut "   > Proteccion de red       : ACTIVO" "Green"
        } else {
            Escribir-Log $txtOut "   > Proteccion de red       : DESACTIVADO [!]" "Yellow"
        }

        # Versión y firmas
        Escribir-Log $txtOut " - Version Antimalware      : $($status.AMServiceVersion)" "Gray"
        Escribir-Log $txtOut " - Ultima actualizacion def.: $($status.AntivirusSignatureLastUpdated)" "Gray"

        # Exclusiones
        if ($pref.ExclusionPath) {
            Escribir-Log $txtOut " [!] ADVERTENCIA: Rutas excluidas detectadas" "Yellow"
            $pref.ExclusionPath | ForEach-Object { Escribir-Log $txtOut "   > $_" "Red" }
        } else {
            Escribir-Log $txtOut " - Exclusiones              : Ninguna detectada" "Green"
        }

    } catch {
        Escribir-Log $txtOut " - Error critico en la consulta de Defender" "Red"
    }
}

# ==============================================================
# Firewall
# ==============================================================

function Auditar-Firewall($txtOut) {
    Escribir-Log $txtOut "`n[2] ESTADO DEL FIREWALL Y REGLAS" "Cyan"
    Get-NetFirewallProfile | ForEach-Object {
        $st  = if ($_.Enabled -eq "True") { "ACTIVO"   } else { "INACTIVO" }
        $col = if ($_.Enabled -eq "True") { "Green"    } else { "Red"      }
        Escribir-Log $txtOut " - Perfil $($_.Name): $st" $col
    }
    $outRules = Get-NetFirewallRule -Direction Outbound -Enabled True -Action Block -ErrorAction SilentlyContinue
    if ($outRules) {
        Escribir-Log $txtOut " REGLAS DE SALIDA (BLOQUEOS ACTIVOS):" "Yellow"
        $outRules | ForEach-Object { Escribir-Log $txtOut "   > Bloqueado: $($_.DisplayName)" "Red" }
    } else {
        Escribir-Log $txtOut " - Reglas de Salida: Sin bloqueos detectados" "Green"
    }
}

function Auditar-Hosts($txtOut) {
    Escribir-Log $txtOut "`n[3] ARCHIVO HOSTS" "Cyan"
    $h = Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_ -match "^\s*[^#\s]" }
    if ($h) {
        Escribir-Log $txtOut " - Modificaciones detectadas" "Yellow"
        $h | ForEach-Object { Escribir-Log $txtOut "   > $_" "DarkGray" }
    } else {
        Escribir-Log $txtOut " - Estado: Sin Modificaciones" "Green"
    }
}

function Auditar-Usuarios($txtOut) {
    Escribir-Log $txtOut "`n[4] USUARIOS" "Cyan"

    # Obtener grupos via net localgroup (más confiable que Get-LocalGroupMember)
    $gruposLocales = @()
    $nombresGrupos = net localgroup 2>$null |
        Where-Object { $_ -match '^\*' } |
        ForEach-Object { $_.TrimStart('*').Trim() }

    foreach ($grupo in $nombresGrupos) {
        $miembros = net localgroup $grupo 2>$null
        $dentroDeMembers = $false
        foreach ($linea in $miembros) {
            if ($linea -match '^-{5,}') { $dentroDeMembers = $true; continue }
            if ($linea -match 'El comando se') { break }
            if ($linea -match 'The command completed') { break }
            if ($dentroDeMembers -and $linea.Trim() -ne '') {
                $gruposLocales += [PSCustomObject]@{
                    Usuario = $linea.Trim()
                    Grupo   = $grupo
                }
            }
        }
    }

    Get-LocalUser | ForEach-Object {
        $nombreUsuario = $_.Name

        $passStatus = ""
        $color      = "White"
        if ($_.Enabled -eq $false) {
            $passStatus = "DESHABILITADA"
            $color      = "Gray"
        } elseif ($_.PasswordNotRequired -eq $true) {
            $passStatus = "SIN CONTRASENA [!]"
            $color      = "Red"
        } elseif ($_.PasswordLastSet -ne $null) {
            $passStatus = "PROTEGIDA"
            $color      = "Green"
        } else {
            $passStatus = "CONTRASENA NO ESTABLECIDA [!]"
            $color      = "Yellow"
        }

        # Fecha de creación via ADSI
        try {
            $adsiUser      = [ADSI]"WinNT://./$nombreUsuario,user"
            $fechaCreacion = $adsiUser.Properties["whenCreated"].Value
            if (-not $fechaCreacion) { $fechaCreacion = "No disponible" }
        } catch {
            $fechaCreacion = "No disponible"
        }

        # Filtrar grupos
        $misGrupos = $gruposLocales | Where-Object { $_.Usuario -ieq $nombreUsuario }

        $listaGrupos = if ($misGrupos) {
            ($misGrupos | ForEach-Object { $_.Grupo }) -join ", "
        } else { "Sin grupos asignados" }

        $esAdmin     = $misGrupos | Where-Object { $_.Grupo -match "Administrador|Administrator" }
        $rolResumido = if ($esAdmin) { "Administrador [!]" } else { "Usuario estandar" }
        $colorRol    = if ($esAdmin) { "Red" } else { "White" }

        Escribir-Log $txtOut " > Usuario: $nombreUsuario" "White"
        Escribir-Log $txtOut "   - Seguridad    : $passStatus" $color
        Escribir-Log $txtOut "   - Ultimo Cambio: $($_.PasswordLastSet)" "DarkGray"
        Escribir-Log $txtOut "   - Creado el    : $fechaCreacion" "DarkGray"
        Escribir-Log $txtOut "   - Rol          : $rolResumido" $colorRol
        Escribir-Log $txtOut "   - Grupos       : $listaGrupos" "DarkCyan"
    }
}

# ==============================================================
# Conexiones Remotas
# ==============================================================
function Auditar-Remoto($txtOut) {
    Escribir-Log $txtOut "`n[5] CONEXIONES REMOTAS (RDP)" "Cyan"
    $ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; ID=1149} -MaxEvents 10 -ErrorAction SilentlyContinue
    if ($ev) {
        $ev | ForEach-Object { Escribir-Log $txtOut "   > IP: $($_.Properties[2].Value) [$($_.TimeCreated)]" "Yellow" }
    } else {
        Escribir-Log $txtOut " - Sin registros de acceso remoto" "Green"
    }
}

# ==============================================================
# Bitlocker - Cifrado de disco
# ==============================================================

function Auditar-BitLocker($txtOut) {
    Escribir-Log $txtOut "`n[6] CIFRADO DE DISCO" "Cyan"
    $bl = Get-BitLockerVolume -MountPoint "C:" -ErrorAction SilentlyContinue
    if ($bl.ProtectionStatus -eq "On") {
        Escribir-Log $txtOut " - Estado: CIFRADO" "Green"
    } else {
        Escribir-Log $txtOut " - Estado: SIN CIFRADO" "Red"
    }
}

# ==============================================================
# Actualizaciones del sistema (Modificado)
# ==============================================================
function Auditar-Updates($txtOut) {
    Escribir-Log $txtOut "`n[7] ACTUALIZACIONES PENDIENTES" "Cyan"
    
    # Verificar estado del servicio Windows Update antes de consultar
    $wuService = Get-Service -Name "wuauserv" -ErrorAction SilentlyContinue
    if ($null -eq $wuService) {
        Escribir-Log $txtOut " - Servicio Windows Update no encontrado en este equipo" "Yellow"
        return
    }
    if ($wuService.StartType -eq "Disabled") {
        Escribir-Log $txtOut " [!] Servicio Windows Update DESHABILITADO" "Red"
        Escribir-Log $txtOut "     Habilite el servicio 'wuauserv' para continuar." "Yellow"
        return
    }

    try {
        $session  = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        # "IsInstalled=0" busca actualizaciones no instaladas
        $s        = $searcher.Search("IsInstalled=0")
        
        $totalUpdates = $s.Updates.Count

        if ($totalUpdates -gt 0) {
            Escribir-Log $txtOut " - Pendientes: $totalUpdates" "Red"
            Escribir-Log $txtOut " --- Detalle de actualizaciones ---" "White"
            
            # Recorremos la lista de actualizaciones para listar los nombres
            foreach ($update in $s.Updates) {
                Escribir-Log $txtOut "  [>] $($update.Title)" "Yellow"
            }
        } else {
            Escribir-Log $txtOut " - Sistema al dia" "Green"
        }
    }
    catch {
        Escribir-Log $txtOut " [!] Error al consultar actualizaciones: $($_.Exception.Message)" "Red"
    }
}

# ==============================================================
# Adatación a cualquier resolución de pantalla
# ==============================================================
$screen     = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$formWidth  = [Math]::Min(780, $screen.Width  - 40)
$formHeight = [Math]::Min(920, $screen.Height - 40)

$f = New-Object System.Windows.Forms.Form
$f.Text          = "WINFOR v0.1"
$f.Size          = New-Object System.Drawing.Size($formWidth, $formHeight)
$f.MinimumSize   = New-Object System.Drawing.Size(600, 500)
$f.BackColor     = [System.Drawing.Color]::FromArgb(15, 15, 15)
$f.StartPosition = "CenterScreen"

# ==============================================================
# Icono en la visualización de la aplicación
# ==============================================================
try {
    $exePath = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $f.Icon  = [System.Drawing.Icon]::ExtractAssociatedIcon($exePath)
} catch { }

# --- CONTROLES ---
$padding   = 20
$btnWidth  = 200
$btnHeight = 45
$headerH   = 130   # altura reservada para checkboxes + botón

$btn           = New-Object System.Windows.Forms.Button
$btn.Text      = "CONSULTAR"
$btn.Size      = New-Object System.Drawing.Size($btnWidth, $btnHeight)
$btn.Location  = New-Object System.Drawing.Point(($formWidth - $btnWidth - $padding), 75)
$btn.BackColor = [System.Drawing.Color]::SteelBlue
$btn.ForeColor = [System.Drawing.Color]::White
$btn.FlatStyle = "Flat"
$btn.Anchor    = "Top, Right"
$f.Controls.Add($btn)

# RichTextBox con scroll automático y anclaje a todos los bordes
$out               = New-Object System.Windows.Forms.RichTextBox
$out.Location      = New-Object System.Drawing.Point($padding, ($headerH + 10))
$out.Size          = New-Object System.Drawing.Size(($formWidth - $padding * 2), ($formHeight - $headerH - 50))
$out.BackColor     = [System.Drawing.Color]::FromArgb(25, 25, 25)
$out.ForeColor     = [System.Drawing.Color]::Gainsboro
$out.Font          = New-Object System.Drawing.Font("Consolas", 9)
$out.ScrollBars    = "Vertical"
$out.WordWrap      = $true
$out.Anchor        = "Top, Bottom, Left, Right"
$f.Controls.Add($out)

# --- CHECKBOXES ---
$c1 = New-Object System.Windows.Forms.CheckBox; $c1.Text = "1. Antivirus";               $c1.ForeColor = "White"; $c1.Location = "30, 30";  $c1.Width = 130; $c1.Checked = $true; $f.Controls.Add($c1)
$c2 = New-Object System.Windows.Forms.CheckBox; $c2.Text = "2. Firewall";                $c2.ForeColor = "White"; $c2.Location = "30, 58";  $c2.Width = 130; $c2.Checked = $true; $f.Controls.Add($c2)
$c3 = New-Object System.Windows.Forms.CheckBox; $c3.Text = "3. Paginas Web bloqueadas";  $c3.ForeColor = "White"; $c3.Location = "30, 86";  $c3.Width = 185; $c3.Checked = $true; $f.Controls.Add($c3)
$c4 = New-Object System.Windows.Forms.CheckBox; $c4.Text = "4. Usuarios";                $c4.ForeColor = "White"; $c4.Location = "230, 30"; $c4.Width = 130; $c4.Checked = $true; $f.Controls.Add($c4)
$c5 = New-Object System.Windows.Forms.CheckBox; $c5.Text = "5. Acceso Remoto";          $c5.ForeColor = "White"; $c5.Location = "230, 58"; $c5.Width = 155; $c5.Checked = $true; $f.Controls.Add($c5)
$c6 = New-Object System.Windows.Forms.CheckBox; $c6.Text = "6. Cifrado de Disco";        $c6.ForeColor = "White"; $c6.Location = "230, 86"; $c6.Width = 155; $c6.Checked = $true; $f.Controls.Add($c6)
$c7 = New-Object System.Windows.Forms.CheckBox; $c7.Text = "7. Actualizaciones pendientes"; $c7.ForeColor = "White"; $c7.Location = "410, 30"; $c7.Width = 210; $c7.Checked = $true; $f.Controls.Add($c7)

# --- ACCIÓN BOTÓN ---
$btn.Add_Click({
    $out.Clear()
    Escribir-Log $out ">>> EJECUTANDO WINFOR v0.1 <<<" "SteelBlue"
    if ($c1.Checked) { Auditar-Defender $out }
    if ($c2.Checked) { Auditar-Firewall $out }
    if ($c3.Checked) { Auditar-Hosts    $out }
    if ($c4.Checked) { Auditar-Usuarios $out }
    if ($c5.Checked) { Auditar-Remoto   $out }
    if ($c6.Checked) { Auditar-BitLocker $out }
    if ($c7.Checked) { Auditar-Updates  $out }
    Escribir-Log $out "`n>>> ANALISIS COMPLETADO <<<" "SteelBlue"
})

[void]$f.ShowDialog()