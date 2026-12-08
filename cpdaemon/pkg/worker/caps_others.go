//go:build !linux

package worker

import "os/exec"

func passNetRaw(*exec.Cmd) bool { return false }
