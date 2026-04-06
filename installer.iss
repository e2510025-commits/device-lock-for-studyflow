#define MyAppName "StudyFlow Device Lock"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "StudyFlow"
#define MyAppExeName "studyflow-lock.exe"

[Setup]
AppId={{A4C13A6A-326E-4F2C-8C75-C96B67902CB9}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\StudyFlow Device Lock
DefaultGroupName=StudyFlow Device Lock
OutputDir=installer-dist
OutputBaseFilename=StudyFlow-Device-Lock-Setup
Compression=lzma
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes

[Languages]
Name: "japanese"; MessagesFile: "compiler:Languages\Japanese.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}";

[Files]
Source: "dist\studyflow-lock.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\StudyFlow Device Lock"; Filename: "{app}\studyflow-lock.exe"
Name: "{autodesktop}\StudyFlow Device Lock"; Filename: "{app}\studyflow-lock.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\studyflow-lock.exe"; Description: "{cm:LaunchProgram,StudyFlow Device Lock}"; Flags: nowait postinstall skipifsilent
