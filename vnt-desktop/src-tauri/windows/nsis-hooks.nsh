!include "LogicLib.nsh"

; The desktop can start another kernel as soon as the service disappears.
; Close it first, while the current service registration still exists.
!macro VNT_PREPARE_FILES action
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  !insertmacro VNT_WAIT_EXECUTABLE "$INSTDIR\${MAINBINARYNAME}.exe"

  nsExec::ExecToLog '"$SYSDIR\sc.exe" query "VntWeb"'
  Pop $0
  ${If} $0 == "0"
    DetailPrint "正在停止 VNT Web Windows 服务..."
    ClearErrors
    ExecShellWait "runas" "$INSTDIR\${MAINBINARYNAME}.exe" '--vnt-service-control ${action} --desktop-config "$APPDATA\com.vnt.desktop\web_access.toml"' SW_HIDE
    ${If} ${Errors}
      !insertmacro VNT_ABORT_FILES "无法执行 VntWeb 服务操作，请检查管理员授权。"
    ${EndIf}
    !if "${action}" == "uninstall"
      nsExec::ExecToLog '"$SYSDIR\sc.exe" query "VntWeb"'
      Pop $0
      ${If} $0 != "1060"
        !insertmacro VNT_ABORT_FILES "VntWeb 服务尚未删除，请关闭服务管理窗口后重试。"
      ${EndIf}
    !endif
  ${ElseIf} $0 != "1060"
    !insertmacro VNT_ABORT_FILES "无法确认 VntWeb 服务状态，请检查权限后重试。"
  ${EndIf}

  ; Also catch an orphan from desktop process mode. A write handle cannot
  ; be opened while Windows is still running the executable image.
  !insertmacro VNT_WAIT_EXECUTABLE "$INSTDIR\vnt2-web.exe"
!macroend

!macro VNT_WAIT_EXECUTABLE path
  StrCpy $2 80
  ${Do}
    ${IfNot} ${FileExists} "${path}"
      ${ExitDo}
    ${EndIf}
    System::Call 'kernel32::CreateFileW(w "${path}", i 0x40000000, i 0, p 0, i 3, i 0x80, p 0) p.r1'
    ${If} $1 P<> -1
      System::Call 'kernel32::CloseHandle(p r1)'
      ${ExitDo}
    ${EndIf}
    IntOp $2 $2 - 1
    ${If} $2 == 0
      !insertmacro VNT_ABORT_FILES "VNT 内核仍在运行或安装文件无法写入，请检查 vnt2-web.exe 后重试。"
    ${EndIf}
    Sleep 250
  ${Loop}
!macroend

!macro VNT_ABORT_FILES message
  DetailPrint "${message}"
  IfSilent +2
  MessageBox MB_OK|MB_ICONSTOP "${message}"
  SetErrorLevel 1
  Abort
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; A fresh install may have no executable at this path yet.
  ${If} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
  ${OrIf} ${FileExists} "$INSTDIR\vnt2-web.exe"
    !insertmacro VNT_PREPARE_FILES stop
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro VNT_PREPARE_FILES uninstall
!macroend
