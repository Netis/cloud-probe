//go:build !linux

package tool

import "github.com/pkg/errors"

var errHostVethLinuxOnly = errors.New("host_veth capture is only supported on linux")

func listVeths() ([]vethLink, error) { return nil, errHostVethLinuxOnly }

func nsidOfPid(int) (int, error) { return 0, errHostVethLinuxOnly }
