==============================================================
  WINFOR v0.1 — 
  Herramienta de auditoría de seguridad para Windows
==============================================================

DESCRIPCIÓN
-----------
WINFOR es una herramienta de auditoría de seguridad desarrollada en PowerShell
con interfaz gráfica (Windows Forms) que permite obtener un diagnóstico rápido
del estado de seguridad de un equipo Windows.

IMPORTANTE: Esta herramienta es SOLO DE CONSULTA. No modifica ninguna
configuración del sistema, no elimina archivos, no altera el registro de
Windows ni ejecuta ninguna acción correctiva. Su único propósito es leer
y mostrar información del estado actual del equipo.


¿QUÉ CONSULTA WINFOR?
--------------------
WINFOR consulta 7 áreas de seguridad, todas basadas en registros y
configuraciones propias del sistema operativo Windows:

  [1] Antivirus (Windows Defender)
      Estado de protección en tiempo real, protección en la nube,
      envío de muestras y rutas de exclusión configuradas, entre otras configuraciones.

  [2] Firewall
      Estado de los perfiles de red (Domain, Private, Public) y
      reglas de bloqueo de salida activas.

  [3] Archivo Hosts
      Modificaciones al archivo hosts del sistema que puedan
      indicar redirecciones no autorizadas de tráfico DNS.

  [4] Usuarios locales
      Cuentas del sistema, estado de contraseñas, último cambio
      de credenciales y cuentas habilitadas o deshabilitadas.

  [5] Acceso remoto (RDP)
      Últimas conexiones entrantes por Escritorio Remoto,
      incluyendo IP de origen y marca de tiempo del evento.

  [6] Cifrado de disco (BitLocker)
      Estado de protección BitLocker sobre la unidad C:.

  [7] Actualizaciones pendientes
      Parches del sistema operativo que aún no han sido instalados.

Toda la información proviene directamente de los registros y APIs del
propio sistema operativo (WMI, Registro de Windows, Event Log, Windows
Update API). WINFOR no consulta servicios externos ni envía ningún dato
fuera del equipo.


REQUISITOS
----------
  - Sistema operativo : Windows 10 / Windows 11
  - PowerShell        : versión 5.1 o superior
  - Permisos          : Administrador (requerido)


POR QUÉ SE REQUIEREN PERMISOS DE ADMINISTRADOR
-----------------------------------------------
Varios de los registros y APIs que consulta WINFOR están protegidos por
el sistema operativo y solo son accesibles con privilegios elevados:

  - Get-MpComputerStatus y Get-MpPreference (Windows Defender)
  - Get-NetFirewallRule y Get-NetFirewallProfile
  - Get-WinEvent con logs de TerminalServices
  - Get-BitLockerVolume
  - Microsoft.Update.Session (Windows Update API)

Por este motivo, el script incluye auto-elevación automática: si se ejecuta
sin privilegios de administrador, solicitará elevación mediante el diálogo
estándar de UAC de Windows antes de continuar.

El script NO guarda, transmite ni registra ningún dato fuera del equipo.


INSTALACIÓN Y USO
-----------------

1. Ejecutar WinFor.exe como Administrador.
2. Presionar "CONSULTAR" para ejecutar la consulta sobre los 7 puntos si estan seleccionados.
3. Puedes seleccionar el o los puntos que quieras consultar, esto quitando la selección de los puntos que no quieres ver.


AVISO LEGAL / DISCLAIMER
-------------------------
WINFOR es una herramienta de auditoría pasiva diseñada para uso en equipos
propios o en entornos donde el usuario tiene autorización explícita para
realizar diagnósticos de seguridad.

El uso de esta herramienta en sistemas sin autorización puede constituir
una infracción legal. El autor no se hace responsable del uso indebido
de este software.

Esta herramienta no reemplaza a un análisis forense profesional ni a
soluciones de seguridad empresariales como EDR o SIEM. Su propósito es
proporcionar una visión rápida del estado de seguridad a nivel local.


CONTRIBUCIONES
--------------
Las contribuciones son bienvenidas. Si quieres proponer mejoras, nuevos
módulos de auditoría o correcciones, puedes abrir un Issue o un Pull
Request en el repositorio.

==============================================================
  Desarrollado con PowerShell + Windows Forms
  WINFOR v0.1 — 2026
==============================================================