!include "MUI2.nsh"

!ifndef APP_VERSION
  !define APP_VERSION "0.4.3"
!endif

!define APP_NAME "Outpost Server"
!define APP_MANAGER_NAME "Outpost Server Manager"
!define APP_PUBLISHER "angelolandingin-dev"
!define APP_EXE "OutpostServerManager.exe"
!define CLI_EXE "outpost-server.exe"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "..\dist\Outpost-Server-Setup-v${APP_VERSION}.exe"
InstallDir "$LOCALAPPDATA\OutpostServer"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ICON "..\assets\outpost-server.ico"
!define MUI_UNICON "..\assets\outpost-server.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Launch ${APP_MANAGER_NAME}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Install"
  SetOutPath "$INSTDIR"

  ; Try graceful close first, then force-kill only Outpost Server Manager / CLI
  ; processes before replacing binaries. Never touch Outpost, Outpost Phoenix,
  ; or Output Messenger.
  nsExec::ExecToStack 'taskkill /IM ${APP_EXE}'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /IM Outpost-Server-Manager-windows-amd64.exe'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /IM ${CLI_EXE}'
  Pop $0
  Pop $1
  Sleep 1500
  nsExec::ExecToStack 'taskkill /F /IM ${APP_EXE}'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /F /IM Outpost-Server-Manager-windows-amd64.exe'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /F /IM ${CLI_EXE}'
  Pop $0
  Pop $1

  File "/oname=${APP_EXE}" "..\dist\Outpost-Server-Manager-windows-amd64.exe"
  File "/oname=${CLI_EXE}" "..\dist\outpost-server-windows-amd64.exe"
  File "..\assets\outpost-server.ico"

  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_MANAGER_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\outpost-server.ico" 0
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\outpost-server.ico" 0

  CreateShortCut "$DESKTOP\${APP_MANAGER_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\outpost-server.ico" 0

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE}"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  nsExec::ExecToStack 'taskkill /IM ${APP_EXE}'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /IM ${CLI_EXE}'
  Pop $0
  Pop $1
  Sleep 1500
  nsExec::ExecToStack 'taskkill /F /IM ${APP_EXE}'
  Pop $0
  Pop $1
  nsExec::ExecToStack 'taskkill /F /IM ${CLI_EXE}'
  Pop $0
  Pop $1

  Delete "$DESKTOP\${APP_MANAGER_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\${APP_MANAGER_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"

  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\${CLI_EXE}"
  Delete "$INSTDIR\outpost-server.ico"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "OutpostServerManager"
  DeleteRegKey HKCU "${UNINST_KEY}"
SectionEnd
