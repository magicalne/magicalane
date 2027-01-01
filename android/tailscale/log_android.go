//go:build android

package main

/*
#cgo LDFLAGS: -llog
#include <android/log.h>
#include <stdlib.h>
*/
import "C"

import "unsafe"

var androidLogTag = C.CString("MagicalaneTsnet")

func writePlatformLog(level, msg string) {
	var prio C.int = C.ANDROID_LOG_INFO
	switch level {
	case "ERROR":
		prio = C.ANDROID_LOG_ERROR
	case "WARN":
		prio = C.ANDROID_LOG_WARN
	}
	cMsg := C.CString(msg)
	C.__android_log_write(prio, androidLogTag, cMsg)
	C.free(unsafe.Pointer(cMsg))
}
