//go:build windows

package main

// ─── 原生对话框：文件夹选择 / 文件选择（导入自选） ───

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	bifReturnOnlyFSDirs     = 0x0001
	bifNewDialogStyle       = 0x0040
	ofnFileMustExist        = 0x1000
	ofnPathMustExist        = 0x0800
	ofnNoChangeDir          = 0x0008
	ofnHideReadOnly         = 0x0004
	coinitApartmentThreaded = 0x2
	maxPathW                = 32768
)

// pickFolder 弹出系统"选择文件夹"对话框。取消返回空串。
func pickFolder(title string) string {
	ole32 := syscall.NewLazyDLL("ole32.dll")
	shell32 := syscall.NewLazyDLL("shell32.dll")
	coInit := ole32.NewProc("CoInitializeEx")
	coUninit := ole32.NewProc("CoUninitialize")
	shBrowse := shell32.NewProc("SHBrowseForFolderW")
	shGetPath := shell32.NewProc("SHGetPathFromIDListW")
	coTaskFree := ole32.NewProc("CoTaskMemFree")

	coInit.Call(0, coinitApartmentThreaded)
	defer coUninit.Call()

	titlePtr, _ := syscall.UTF16PtrFromString(title)
	display := make([]uint16, maxPathW)
	type browseInfoW struct {
		hwndOwner      uintptr
		pidlRoot       uintptr
		pszDisplayName uintptr
		lpszTitle      uintptr
		ulFlags        uint32
		lpfn           uintptr
		lParam         uintptr
		iImage         int32
	}
	params := browseInfoW{
		pszDisplayName: uintptr(unsafe.Pointer(&display[0])),
		lpszTitle:      uintptr(unsafe.Pointer(titlePtr)),
		ulFlags:        bifReturnOnlyFSDirs | bifNewDialogStyle,
	}
	pidl, _, _ := shBrowse.Call(uintptr(unsafe.Pointer(&params)))
	if pidl == 0 {
		return ""
	}
	defer coTaskFree.Call(pidl)
	path := make([]uint16, maxPathW)
	r, _, _ := shGetPath.Call(pidl, uintptr(unsafe.Pointer(&path[0])))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(path)
}

// pickFile 弹出系统"选择文件"对话框。filter 形如 "导出文件|*.txt;*.clawdaddy|全部文件|*.*"。
// 取消返回空串。
func pickFile(title, filter string) string {
	comdlg32 := syscall.NewLazyDLL("comdlg32.dll")
	proc := comdlg32.NewProc("GetOpenFileNameW")

	// filter: "显示名\x00模式\x00显示名\x00模式\x00\x00"
	pairs := splitFilter(filter)
	var filterBuf []uint16
	for _, p := range pairs {
		filterBuf = append(filterBuf, utf16z(p[0])...)
		filterBuf = append(filterBuf, utf16z(p[1])...)
	}
	filterBuf = append(filterBuf, 0)

	titlePtr, _ := syscall.UTF16PtrFromString(title)
	fileBuf := make([]uint16, maxPathW)

	type openFileNameW struct {
		lStructSize       uint32
		hwndOwner         uintptr
		hInstance         uintptr
		lpstrFilter       uintptr
		lpstrCustomFilter uintptr
		nMaxCustFilter    uint32
		nFilterIndex      uint32
		lpstrFile         uintptr
		nMaxFile          uint32
		lpstrFileTitle    uintptr
		nMaxFileTitle     uint32
		lpstrInitialDir   uintptr
		lpstrTitle        uintptr
		Flags             uint32
		nFileOffset       uint16
		nFileExtension    uint16
		lpstrDefExt       uintptr
		lCustData         uintptr
		lpfnHook          uintptr
		lpTemplateName    uintptr
		pvReserved        uintptr
		dwReserved        uint32
		FlagsEx           uint32
	}
	params := openFileNameW{
		lStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		lpstrFilter: uintptr(unsafe.Pointer(&filterBuf[0])),
		lpstrFile:   uintptr(unsafe.Pointer(&fileBuf[0])),
		nMaxFile:    uint32(len(fileBuf)),
		lpstrTitle:  uintptr(unsafe.Pointer(titlePtr)),
		Flags:       ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir | ofnHideReadOnly,
	}
	r, _, _ := proc.Call(uintptr(unsafe.Pointer(&params)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(fileBuf)
}

// splitFilter "显示名|模式1;模式2|显示名2|模式2" → [][]string
func splitFilter(filter string) [][2]string {
	var out [][2]string
	parts := splitStr(filter, "|")
	for i := 0; i+1 < len(parts); i += 2 {
		out = append(out, [2]string{parts[i], parts[i+1]})
	}
	if len(out) == 0 {
		out = append(out, [2]string{"全部文件", "*.*"})
	}
	return out
}

func splitStr(s, sep string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if string(r) == sep {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(r)
		}
	}
	out = append(out, cur)
	return out
}

func utf16z(s string) []uint16 {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return []uint16{0}
	}
	return u
}

var _ = fmt.Sprintf
