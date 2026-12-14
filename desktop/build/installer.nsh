# Additions to the Windows installer: a page that asks about shortcuts and the
# command line, and the matching clean-up in the uninstaller.
#
# The command-line entry puts "<install folder>\bin" on PATH, never the install
# folder itself (it is full of DLLs that must not shadow other programs). That
# folder only holds huntingbadguys.cmd, which starts the app.

!define HBG_PREFS "Software\HuntingBadGuys\Installer"
!define HBG_POWERSHELL "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"

!macro hbgPath ACTION
  InitPluginsDir
  File "/oname=$PLUGINSDIR\hbg-path.ps1" "${BUILD_RESOURCES_DIR}\path.ps1"
  ${if} $installMode == "all"
    nsExec::Exec '"${HBG_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\hbg-path.ps1" ${ACTION} machine "$INSTDIR\bin"'
  ${else}
    nsExec::Exec '"${HBG_POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\hbg-path.ps1" ${ACTION} user "$INSTDIR\bin"'
  ${endif}
  Pop $R8
  # Tell running programs (Explorer, new terminals) that the environment changed.
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=3000
!macroend

!ifndef BUILD_UNINSTALLER
  Var HbgLoaded
  Var HbgDesktop
  Var HbgStartMenu
  Var HbgPath
  Var HbgDesktopBox
  Var HbgStartMenuBox
  Var HbgPathBox

  # Defaults, or what was chosen the last time this app was installed.
  !macro hbgLoadChoices
    ${if} $HbgLoaded != "1"
      StrCpy $HbgLoaded "1"
      StrCpy $HbgDesktop "1"
      StrCpy $HbgStartMenu "1"
      StrCpy $HbgPath "1"
      ReadRegStr $R8 HKCU "${HBG_PREFS}" "Desktop"
      ${if} $R8 != ""
        StrCpy $HbgDesktop $R8
      ${endif}
      ReadRegStr $R8 HKCU "${HBG_PREFS}" "StartMenu"
      ${if} $R8 != ""
        StrCpy $HbgStartMenu $R8
      ${endif}
      ReadRegStr $R8 HKCU "${HBG_PREFS}" "Path"
      ${if} $R8 != ""
        StrCpy $HbgPath $R8
      ${endif}
    ${endif}
  !macroend

  !macro customPageAfterChangeDir
    Page custom HbgOptionsShow HbgOptionsLeave

    Function HbgOptionsShow
      !insertmacro hbgLoadChoices
      !insertmacro MUI_HEADER_TEXT "Shortcuts and command line" "Choose how you want to start ${PRODUCT_NAME}."
      nsDialogs::Create 1018
      Pop $0
      ${if} $0 == error
        Abort
      ${endif}

      ${NSD_CreateLabel} 0 0 100% 12u "Shortcuts"
      Pop $0
      ${NSD_CreateCheckbox} 8u 15u 100% 12u "Create a &desktop shortcut"
      Pop $HbgDesktopBox
      ${NSD_CreateCheckbox} 8u 30u 100% 12u "Add to the &Start menu"
      Pop $HbgStartMenuBox

      ${NSD_CreateLabel} 0 54u 100% 12u "Command line"
      Pop $0
      ${NSD_CreateCheckbox} 8u 69u 100% 12u "Add to &PATH, so the command $\"huntingbadguys$\" starts the app from a terminal"
      Pop $HbgPathBox
      ${NSD_CreateLabel} 20u 83u 90% 20u "Takes effect in terminals opened after the installation."
      Pop $0

      ${if} $HbgDesktop == "1"
        ${NSD_Check} $HbgDesktopBox
      ${endif}
      ${if} $HbgStartMenu == "1"
        ${NSD_Check} $HbgStartMenuBox
      ${endif}
      ${if} $HbgPath == "1"
        ${NSD_Check} $HbgPathBox
      ${endif}
      nsDialogs::Show
    FunctionEnd

    Function HbgOptionsLeave
      ${NSD_GetState} $HbgDesktopBox $HbgDesktop
      ${NSD_GetState} $HbgStartMenuBox $HbgStartMenu
      ${NSD_GetState} $HbgPathBox $HbgPath
    FunctionEnd
  !macroend

  # Runs after the files are copied and the default shortcuts are made.
  !macro customInstall
    !insertmacro hbgLoadChoices

    ${if} $HbgDesktop == "1"
      ${ifNot} ${FileExists} "$newDesktopLink"
        CreateShortCut "$newDesktopLink" "$appExe" "" "$appExe" 0 "" "" "${APP_DESCRIPTION}"
        ClearErrors
        WinShell::SetLnkAUMI "$newDesktopLink" "${APP_ID}"
      ${endif}
    ${else}
      WinShell::UninstShortcut "$newDesktopLink"
      Delete "$newDesktopLink"
    ${endif}

    ${if} $HbgStartMenu == "1"
      ${ifNot} ${FileExists} "$newStartMenuLink"
        CreateShortCut "$newStartMenuLink" "$appExe" "" "$appExe" 0 "" "" "${APP_DESCRIPTION}"
        ClearErrors
        WinShell::SetLnkAUMI "$newStartMenuLink" "${APP_ID}"
      ${endif}
      StrCpy $launchLink "$newStartMenuLink"
    ${else}
      WinShell::UninstShortcut "$newStartMenuLink"
      Delete "$newStartMenuLink"
      StrCpy $launchLink "$appExe"
    ${endif}

    # The small launcher behind the "huntingbadguys" command.
    CreateDirectory "$INSTDIR\bin"
    FileOpen $R9 "$INSTDIR\bin\huntingbadguys.cmd" w
    FileWrite $R9 "@echo off$\r$\n"
    FileWrite $R9 "start $\"$\" $\"%~dp0..\${APP_EXECUTABLE_FILENAME}$\" %*$\r$\n"
    FileClose $R9

    ${if} $HbgPath == "1"
      !insertmacro hbgPath add
    ${else}
      !insertmacro hbgPath remove
    ${endif}

    WriteRegStr HKCU "${HBG_PREFS}" "Desktop" "$HbgDesktop"
    WriteRegStr HKCU "${HBG_PREFS}" "StartMenu" "$HbgStartMenu"
    WriteRegStr HKCU "${HBG_PREFS}" "Path" "$HbgPath"

    # Refresh the desktop and the Start menu.
    System::Call 'shell32::SHChangeNotify(i, i, i, i) v (0x08000000, 0, 0, 0)'
  !macroend
!endif

!macro customUnInstall
  # During an upgrade the old version is removed first: keep PATH and the
  # remembered choices, the new installer applies them again.
  ${ifNot} ${isUpdated}
    !insertmacro hbgPath remove
    DeleteRegKey HKCU "${HBG_PREFS}"
    DeleteRegKey /ifempty HKCU "Software\HuntingBadGuys"
  ${endif}
!macroend
