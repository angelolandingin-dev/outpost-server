//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"

	"github.com/angelolandingin-dev/outpost-server/assets"
)

const (
	singleInstanceMutexName = `Local\OutpostServerManagerSingleInstanceMutex`
	appUserModelID          = "OutpostServer.Desktop.Manager"
	autostartRegValueName   = "OutpostServerManager"
	trayClassName           = "OutpostServerManagerTrayWnd"

	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmLButtonUp     = 0x0202
	wmLButtonDbl    = 0x0203
	wmRButtonUp     = 0x0205
	wmUser          = 0x0400
	wmTrayCallback  = wmUser + 51
	wmUpdateTooltip = wmUser + 52

	nimAdd     = 0x00000000
	nimModify  = 0x00000001
	nimDelete  = 0x00000002
	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString       = 0x00000000
	mfGrayed       = 0x00000001
	mfSeparator    = 0x00000800
	tpmRightButton = 0x0002
	tpmReturnCmd   = 0x0100

	swRestore = 9
	swShow    = 5

	menuOpen       = 1001
	menuToggleSrv  = 1002
	menuOpenWeb    = 1003
	menuQuit       = 1004
	errorAlreadyEx = 183
)

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")

	procCreateMutexW              = modKernel32.NewProc("CreateMutexW")
	procCloseHandle               = modKernel32.NewProc("CloseHandle")
	procGetModuleHandleW          = modKernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW          = modUser32.NewProc("RegisterClassExW")
	procRegisterWindowMessageW    = modUser32.NewProc("RegisterWindowMessageW")
	procCreateWindowExW           = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW            = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow             = modUser32.NewProc("DestroyWindow")
	procPostMessageW              = modUser32.NewProc("PostMessageW")
	procPostQuitMessage           = modUser32.NewProc("PostQuitMessage")
	procGetMessageW               = modUser32.NewProc("GetMessageW")
	procTranslateMessage          = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW          = modUser32.NewProc("DispatchMessageW")
	procFindWindowW               = modUser32.NewProc("FindWindowW")
	procShowWindow                = modUser32.NewProc("ShowWindow")
	procSetForegroundWindow       = modUser32.NewProc("SetForegroundWindow")
	procCreatePopupMenu           = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW               = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu            = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu               = modUser32.NewProc("DestroyMenu")
	procGetCursorPos              = modUser32.NewProc("GetCursorPos")
	procCreateIconFromResourceEx  = modUser32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon               = modUser32.NewProc("DestroyIcon")
	procShellNotifyIconW          = modShell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW             = modShell32.NewProc("ShellExecuteW")
	procSetCurrentProcessAUMID    = modShell32.NewProc("SetCurrentProcessExplicitAppUserModelID")
)

var (
	instanceMutexMu sync.Mutex
	instanceMutex   uintptr
)

func AcquireSingleInstance(windowTitle string, waitForExit bool) bool {
	namePtr, err := syscall.UTF16PtrFromString(singleInstanceMutexName)
	if err != nil {
		return true
	}
	attempts := 1
	if waitForExit {
		attempts = 40 // wait up to ~10s for the previous instance to finish exiting after --updated
	}
	for i := 0; i < attempts; i++ {
		instanceMutexMu.Lock()
		h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
		if h == 0 {
			instanceMutexMu.Unlock()
			return true
		}
		if errno, ok := callErr.(syscall.Errno); ok && errno == errorAlreadyEx {
			_, _, _ = procCloseHandle.Call(h)
			instanceMutexMu.Unlock()
			if waitForExit && i+1 < attempts {
				time.Sleep(250 * time.Millisecond)
				continue
			}
			if titlePtr, err := syscall.UTF16PtrFromString(windowTitle); err == nil {
				hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
				if hwnd != 0 {
					_, _, _ = procShowWindow.Call(hwnd, swRestore)
					_, _, _ = procShowWindow.Call(hwnd, swShow)
					_, _, _ = procSetForegroundWindow.Call(hwnd)
				}
			}
			return false
		}
		instanceMutex = h
		instanceMutexMu.Unlock()
		return true
	}
	return false
}

func ReleaseSingleInstance() {
	instanceMutexMu.Lock()
	defer instanceMutexMu.Unlock()
	if instanceMutex != 0 {
		_, _, _ = procCloseHandle.Call(instanceMutex)
		instanceMutex = 0
	}
}

func InitAppUserModelID() {
	if ptr, err := syscall.UTF16PtrFromString(appUserModelID); err == nil {
		_, _, _ = procSetCurrentProcessAUMID.Call(uintptr(unsafe.Pointer(ptr)))
	}
}

func OpenExternal(target string) error {
	verb, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), 0, 0, swShow)
	if r <= 32 {
		return fmt.Errorf("ShellExecuteW failed (%d)", r)
	}
	return nil
}

func GetWindowsAutostart() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(autostartRegValueName)
	return err == nil && val != ""
}

func SetWindowsAutostart(enabled bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enabled {
		err := k.DeleteValue(autostartRegValueName)
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue(autostartRegValueName, `"`+exe+`"`)
}

type TrayCallbacks struct {
	OnShow          func()
	OnToggleServer  func()
	OnOpenWeb       func()
	OnQuit          func()
	IsRunning       func() bool
	WebAdminEnabled func() bool
}

type TrayController struct {
	mu        sync.Mutex
	hwnd      uintptr
	stopping  bool
	readyOnce sync.Once
	ready     chan struct{}
	done      chan struct{}
}

type trayInstance struct {
	cb      TrayCallbacks
	hIcon   uintptr
	lastTip string
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct{ x, y int32 }

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeoutOrVer    uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

var (
	trayRegistryMu   sync.Mutex
	trayRegistry     = map[uintptr]*trayInstance{}
	wmTaskbarCreated uint32
)

func trayTooltipText(cb TrayCallbacks) string {
	if cb.IsRunning != nil {
		if cb.IsRunning() {
			return "Outpost Server Manager — Running"
		}
		return "Outpost Server Manager — Stopped"
	}
	return "Outpost Server Manager"
}

func makeNotifyIconData(hwnd, hIcon uintptr, tip string) notifyIconDataW {
	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayCallback,
		hIcon:            hIcon,
	}
	u16 := syscall.StringToUTF16(tip)
	if len(u16) > len(nid.szTip) {
		u16 = append(u16[:len(nid.szTip)-1], 0)
	}
	copy(nid.szTip[:], u16)
	return nid
}

func StartTray(cb TrayCallbacks) *TrayController {
	tc := &TrayController{
		ready: make(chan struct{}),
		done:  make(chan struct{}),
	}
	signalReady := func() {
		tc.readyOnce.Do(func() { close(tc.ready) })
	}
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer signalReady()
		defer close(tc.done)

		if msgPtr, err := syscall.UTF16PtrFromString("TaskbarCreated"); err == nil {
			if id, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(msgPtr))); id != 0 {
				trayRegistryMu.Lock()
				wmTaskbarCreated = uint32(id)
				trayRegistryMu.Unlock()
			}
		}

		hInst, _, _ := procGetModuleHandleW.Call(0)
		clsPtr, _ := syscall.UTF16PtrFromString(trayClassName)
		titlePtr, _ := syscall.UTF16PtrFromString("Outpost Server Manager Tray")

		wndProc := syscall.NewCallback(trayWndProc)
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   wndProc,
			hInstance:     hInst,
			lpszClassName: clsPtr,
		}
		_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		hwnd, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(clsPtr)),
			uintptr(unsafe.Pointer(titlePtr)),
			0, 0, 0, 0, 0,
			0, 0, hInst, 0,
		)
		if hwnd == 0 {
			return
		}

		hIcon := createIconFromICOBytes(assets.IconICO, 32)
		initialTip := trayTooltipText(cb)
		inst := &trayInstance{
			cb:      cb,
			hIcon:   hIcon,
			lastTip: initialTip,
		}

		trayRegistryMu.Lock()
		trayRegistry[hwnd] = inst
		trayRegistryMu.Unlock()

		nid := makeNotifyIconData(hwnd, hIcon, initialTip)
		_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))

		tc.mu.Lock()
		tc.hwnd = hwnd
		earlyStop := tc.stopping
		tc.mu.Unlock()
		signalReady()

		if earlyStop {
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		}

		// Periodically refresh the tray tooltip so live Running/Stopped transitions
		// triggered from Web Admin or CLI also reflect in the system tray.
		stopTicker := make(chan struct{})
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopTicker:
					return
				case <-ticker.C:
					tc.RefreshTooltip()
				}
			}
		}()

		var m msg
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
		close(stopTicker)

		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
		if hIcon != 0 {
			_, _, _ = procDestroyIcon.Call(hIcon)
		}
		trayRegistryMu.Lock()
		delete(trayRegistry, hwnd)
		trayRegistryMu.Unlock()
	}()
	return tc
}

// RefreshTooltip posts a message to the tray window thread to update the
// tooltip text if the server's running state changed.
func (tc *TrayController) RefreshTooltip() {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	hwnd := tc.hwnd
	stopping := tc.stopping
	tc.mu.Unlock()
	if hwnd != 0 && !stopping {
		_, _, _ = procPostMessageW.Call(hwnd, wmUpdateTooltip, 0, 0)
	}
}

func (tc *TrayController) Stop() {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	tc.stopping = true
	hwnd := tc.hwnd
	tc.mu.Unlock()

	if hwnd == 0 {
		select {
		case <-tc.ready:
		case <-tc.done:
			return
		case <-time.After(2 * time.Second):
			return
		}
		tc.mu.Lock()
		hwnd = tc.hwnd
		tc.mu.Unlock()
	}
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
	select {
	case <-tc.done:
	case <-time.After(3 * time.Second):
	}
}

func trayWndProc(hwnd uintptr, uMsg uint32, wParam, lParam uintptr) uintptr {
	trayRegistryMu.Lock()
	taskbarMsg := wmTaskbarCreated
	inst := trayRegistry[hwnd]
	trayRegistryMu.Unlock()

	if taskbarMsg != 0 && uMsg == taskbarMsg && inst != nil {
		tip := trayTooltipText(inst.cb)
		inst.lastTip = tip
		nid := makeNotifyIconData(hwnd, inst.hIcon, tip)
		_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
		return 0
	}

	switch uMsg {
	case wmClose:
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	case wmUpdateTooltip:
		if inst != nil {
			tip := trayTooltipText(inst.cb)
			if tip != inst.lastTip {
				inst.lastTip = tip
				nid := makeNotifyIconData(hwnd, inst.hIcon, tip)
				_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
			}
		}
		return 0
	case wmTrayCallback:
		ev := uint32(lParam)
		if inst == nil {
			return 0
		}
		cb := inst.cb
		switch ev {
		case wmLButtonUp, wmLButtonDbl:
			if cb.OnShow != nil {
				go cb.OnShow()
			}
		case wmRButtonUp:
			showTrayMenu(hwnd, cb)
		}
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(uMsg), wParam, lParam)
	return ret
}

func showTrayMenu(hwnd uintptr, cb TrayCallbacks) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	appendItem := func(id uintptr, label string, flags uintptr) {
		p, _ := syscall.UTF16PtrFromString(label)
		_, _, _ = procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(p)))
	}

	appendItem(menuOpen, "Open Outpost Server Manager", mfString)
	toggleLabel := "Start Server"
	if cb.IsRunning != nil && cb.IsRunning() {
		toggleLabel = "Stop Server"
	}
	appendItem(menuToggleSrv, toggleLabel, mfString)
	webFlags := uintptr(mfString)
	if cb.WebAdminEnabled != nil && !cb.WebAdminEnabled() {
		webFlags |= mfGrayed
	}
	appendItem(menuOpenWeb, "Open Web Admin", webFlags)
	_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	appendItem(menuQuit, "Quit", mfString)

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	cmd, _, _ := procTrackPopupMenu.Call(menu, tpmRightButton|tpmReturnCmd, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
	switch cmd {
	case menuOpen:
		if cb.OnShow != nil {
			go cb.OnShow()
		}
	case menuToggleSrv:
		if cb.OnToggleServer != nil {
			go cb.OnToggleServer()
		}
	case menuOpenWeb:
		if cb.OnOpenWeb != nil {
			go cb.OnOpenWeb()
		}
	case menuQuit:
		if cb.OnQuit != nil {
			go cb.OnQuit()
		}
	}
}

// createIconFromICOBytes extracts the closest frame from a PNG-in-ICO buffer.
func createIconFromICOBytes(ico []byte, desired int) uintptr {
	if len(ico) < 6 {
		return 0
	}
	count := int(binary.LittleEndian.Uint16(ico[4:6]))
	if count <= 0 || len(ico) < 6+count*16 {
		return 0
	}
	bestIdx := 0
	bestDiff := 1 << 30
	for i := 0; i < count; i++ {
		off := 6 + i*16
		w := int(ico[off])
		if w == 0 {
			w = 256
		}
		diff := w - desired
		if diff < 0 {
			diff = -diff
		}
		if diff < bestDiff {
			bestDiff = diff
			bestIdx = i
		}
	}
	off := 6 + bestIdx*16
	size := int(binary.LittleEndian.Uint32(ico[off+8 : off+12]))
	dataOff := int(binary.LittleEndian.Uint32(ico[off+12 : off+16]))
	if size <= 0 || dataOff < 0 || dataOff+size > len(ico) {
		return 0
	}
	frame := ico[dataOff : dataOff+size]
	hIcon, _, _ := procCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&frame[0])),
		uintptr(len(frame)),
		1,
		0x00030000,
		uintptr(desired),
		uintptr(desired),
		0,
	)
	return hIcon
}
