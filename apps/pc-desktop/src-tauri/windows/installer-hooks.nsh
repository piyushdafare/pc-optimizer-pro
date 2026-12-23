; NSIS lifecycle hooks for ApexOptService (PC Optimizer Pro).
; Uses fixed arguments via sc.exe and fails gracefully if installed per-user
; without administrative privileges.

!macro NSIS_HOOK_PREINSTALL
  ; Stop an existing service instance cleanly before replacing binaries.
  nsExec::ExecToStack '"$SYSDIR\sc.exe" stop ApexOptService'
  Pop $0
  Pop $1
  Sleep 750
!macroend

!macro NSIS_HOOK_POSTINSTALL
  IfFileExists "$INSTDIR\pc-service.exe" 0 _apexopt_no_service_bin
    ; Query existing service; update binPath on upgrade or create fresh.
    nsExec::ExecToStack '"$SYSDIR\sc.exe" query ApexOptService'
    Pop $0
    Pop $1
    IntCmp $0 0 _apexopt_update_service _apexopt_create_service _apexopt_create_service

  _apexopt_create_service:
    nsExec::ExecToStack '"$SYSDIR\sc.exe" create ApexOptService binPath= "\"$INSTDIR\pc-service.exe\"" start= auto obj= LocalSystem DisplayName= "PC Optimizer Pro Service"'
    Pop $0
    Pop $1
    IntCmp $0 0 _apexopt_configure_service _apexopt_service_skipped _apexopt_service_skipped

  _apexopt_update_service:
    nsExec::ExecToStack '"$SYSDIR\sc.exe" config ApexOptService binPath= "\"$INSTDIR\pc-service.exe\"" start= auto obj= LocalSystem DisplayName= "PC Optimizer Pro Service"'
    Pop $0
    Pop $1
    IntCmp $0 0 _apexopt_configure_service _apexopt_service_skipped _apexopt_service_skipped

  _apexopt_configure_service:
    nsExec::ExecToStack '"$SYSDIR\sc.exe" description ApexOptService "Minimal elevated backend for PC Optimizer Pro (Named Pipe IPC only)."'
    Pop $0
    Pop $1
    nsExec::ExecToStack '"$SYSDIR\sc.exe" failure ApexOptService reset= 86400 actions= restart/5000/restart/15000/none/0'
    Pop $0
    Pop $1
    nsExec::ExecToStack '"$SYSDIR\sc.exe" start ApexOptService'
    Pop $0
    Pop $1
    Goto _apexopt_done

  _apexopt_service_skipped:
    DetailPrint "Skipping ApexOptService registration (per-user install or insufficient privileges). The desktop app will run in read-only offline diagnostic mode."
    Goto _apexopt_done

  _apexopt_no_service_bin:
    DetailPrint "pc-service.exe not bundled in this build; skipping service setup."

  _apexopt_done:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToStack '"$SYSDIR\sc.exe" stop ApexOptService'
  Pop $0
  Pop $1
  Sleep 750
  nsExec::ExecToStack '"$SYSDIR\sc.exe" delete ApexOptService'
  Pop $0
  Pop $1
!macroend
