package worker

import (
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func TestPassNetRaw(t *testing.T) {
	cmd := exec.Command("true")
	got := passNetRaw(cmd)
	switch {
	case os.Geteuid() == 0:
		assert.False(t, got, "root hands every capability to its child already")
		assert.Nil(t, cmd.SysProcAttr)
	case permittedHas(unix.CAP_NET_RAW):
		assert.True(t, got)
		assert.Equal(t, []uintptr{unix.CAP_NET_RAW}, cmd.SysProcAttr.AmbientCaps)
	default:
		assert.False(t, got, "an ambient capability not in the permitted set would fail the exec")
		assert.Nil(t, cmd.SysProcAttr)
	}
}
