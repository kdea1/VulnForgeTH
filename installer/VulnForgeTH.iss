; Instalador de VulnForgeTH (Inno Setup).
;
; Empaqueta la carpeta ya compilada por PyInstaller (dist/VulnForgeTH/)
; en un instalador .exe tradicional: crea accesos directos (Menu Inicio
; y, opcional, Escritorio), registra un desinstalador en
; "Agregar o quitar programas", y NO toca ~/.vulnforge (los proyectos
; del usuario) ni al desinstalar.
;
; Compilar (requiere dist/VulnForgeTH/ ya generado con VulnForgeTH.spec):
;   "C:\Users\<usuario>\AppData\Local\Programs\Inno Setup 6\ISCC.exe" installer\VulnForgeTH.iss
;
; El instalador resultante queda en installer\output\VulnForgeTH_Setup_v<version>.exe
;
; NO esta firmado digitalmente (requiere un certificado de firma de
; codigo pago) - Windows SmartScreen probablemente advierta la primera
; vez que se ejecuta, como con cualquier instalador sin firmar.

#define MyAppName "VulnForgeTH"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "Ernesto Lopez"
#define MyAppExeName "VulnForgeTH.exe"

[Setup]
AppId={{9AFF21A3-8892-4D81-A7DD-E0E2893859F2}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=output
OutputBaseFilename=VulnForgeTH_Setup_v{#MyAppVersion}
Compression=lzma
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}
ArchitecturesInstallIn64BitMode=x64compatible
; Por defecto instala solo para el usuario actual (sin pedir UAC); la
; herramienta es de uso individual, no necesita privilegios de admin
; para escribir sus datos (~/.vulnforge). El usuario puede elegir
; "instalar para todos los usuarios" en el dialogo si lo prefiere.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "Crear un acceso directo en el Escritorio"; GroupDescription: "Accesos directos adicionales:"; Flags: unchecked

[Files]
; Toda la carpeta que arma PyInstaller (el .exe + _internal/).
Source: "..\dist\VulnForgeTH\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Desinstalar {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Abrir {#MyAppName} ahora"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Solo borra lo que instalo este instalador (la carpeta del programa).
; ~/.vulnforge (proyectos, CA local, logs) NUNCA se toca al desinstalar
; - es responsabilidad explicita del usuario borrarlo si quiere, igual
; que se documenta para la version portable (zip).
Type: filesandordirs; Name: "{app}"
