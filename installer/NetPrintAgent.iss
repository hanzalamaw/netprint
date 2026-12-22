#define MyAppName "NetPrint Local Capture Agent"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "NetPrint"
#define MyAppExeName "NetPrintAgent.exe"

[Setup]
AppId={{B17F3A42-4D72-4E70-8EF6-A3D108A9C5E1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\NetPrint
DefaultGroupName=NetPrint
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
OutputDir=Output
OutputBaseFilename=NetPrintAgentSetup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked
Name: "installwireshark"; Description: "Install Wireshark and Npcap from the official package (recommended if not already installed)"; GroupDescription: "Capture prerequisites:"; Flags: checkedonce

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "Install-Wireshark.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\NetPrint Local Capture Agent"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\NetPrint Local Capture Agent"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\Install-Wireshark.ps1"""; Description: "Install/check Wireshark + Npcap"; Flags: postinstall waituntilterminated skipifsilent; Tasks: installwireshark
Filename: "{app}\{#MyAppExeName}"; Description: "Launch NetPrint Local Capture Agent"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\NetPrint\__pycache__"
