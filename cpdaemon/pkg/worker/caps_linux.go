//go:build linux

package worker

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// passNetRaw hands CAP_NET_RAW to cpworker through the ambient set when cpdaemon runs as non-root with the
// capability in its permitted set, which comes from the cap_net_raw+p file capability of the image. A non-root
// process loses its capabilities at execve, and no_new_privs (allowPrivilegeEscalation: false) keeps a file
// capability on cpworker from restoring them; ambient capabilities are kept. Root needs nothing: its child gets
// every capability anyway, and asking for ambient capabilities would make the exec fail on a kernel without them.
func passNetRaw(cmd *exec.Cmd) bool {
	if os.Geteuid() == 0 || !permittedHas(unix.CAP_NET_RAW) {
		return false
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{AmbientCaps: []uintptr{unix.CAP_NET_RAW}}
	return true
}

func permittedHas(capability int) bool {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return false
	}
	return data[capability/32].Permitted&(1<<(uint(capability)%32)) != 0
}
