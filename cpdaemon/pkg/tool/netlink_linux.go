package tool

import (
	"encoding/binary"
	"strings"
	"syscall"

	"github.com/pkg/errors"
	"golang.org/x/sys/unix"
)

// listVeths dumps the links of the current (host) netns with RTM_GETLINK and keeps the veths. GET requests need no
// capability.
func listVeths() ([]vethLink, error) {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return nil, errors.Wrap(err, "RTM_GETLINK")
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, errors.Wrap(err, "parse RTM_GETLINK reply")
	}
	var res []vethLink
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Type == syscall.NLMSG_DONE {
			break
		}
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < unix.SizeofIfInfomsg {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			return nil, errors.Wrap(err, "parse link attributes")
		}
		// struct ifinfomsg: family u8, pad u8, type u16, index s32, ...
		link := vethLink{PeerNsid: nsidNotAssigned}
		link.Ifindex = int(int32(binary.NativeEndian.Uint32(m.Data[4:8])))
		var kind string
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.IFLA_IFNAME:
				link.Name = strings.TrimRight(string(a.Value), "\x00")
			case unix.IFLA_LINK:
				if len(a.Value) >= 4 {
					link.PeerIfindex = int(binary.NativeEndian.Uint32(a.Value))
				}
			case unix.IFLA_LINK_NETNSID:
				if len(a.Value) >= 4 {
					link.PeerNsid = int(int32(binary.NativeEndian.Uint32(a.Value)))
				}
			case unix.IFLA_LINKINFO:
				if v, ok := nestedAttr(a.Value, unix.IFLA_INFO_KIND); ok {
					kind = strings.TrimRight(string(v), "\x00")
				}
			}
		}
		if kind == "veth" {
			res = append(res, link)
		}
	}
	return res, nil
}

// nestedAttr returns the value of attribute typ in a block of rtattrs.
func nestedAttr(b []byte, typ uint16) ([]byte, bool) {
	for len(b) >= unix.SizeofRtAttr {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		t := binary.NativeEndian.Uint16(b[2:4]) &^ unix.NLA_F_NESTED
		if l < unix.SizeofRtAttr || l > len(b) {
			return nil, false
		}
		if t == typ {
			return b[unix.SizeofRtAttr:l], true
		}
		b = b[min(rtaAlign(l), len(b)):]
	}
	return nil, false
}

func rtaAlign(l int) int { return (l + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1) }

// nsidOfPid asks RTM_GETNSID for the nsid, in the current netns, of the netns of pid. The kernel looks the pid up
// in the caller's pid namespace and does no ptrace check, so it needs no capability; hostPID makes every pid of
// the node visible.
func nsidOfPid(pid int) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return 0, errors.Wrap(err, "netlink socket")
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, errors.Wrap(err, "netlink bind")
	}

	// nlmsghdr, rtgenmsg padded to 4 bytes, NETNSA_PID u32.
	const reqLen = unix.SizeofNlMsghdr + 4 + unix.SizeofRtAttr + 4
	req := make([]byte, reqLen)
	ne := binary.NativeEndian
	ne.PutUint32(req[0:4], reqLen)
	ne.PutUint16(req[4:6], unix.RTM_GETNSID)
	ne.PutUint16(req[6:8], unix.NLM_F_REQUEST)
	ne.PutUint32(req[8:12], 1) // seq
	req[16] = unix.AF_UNSPEC
	ne.PutUint16(req[20:22], unix.SizeofRtAttr+4)
	ne.PutUint16(req[22:24], unix.NETNSA_PID)
	ne.PutUint32(req[24:28], uint32(pid))
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, errors.Wrap(err, "send RTM_GETNSID")
	}

	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return 0, errors.Wrap(err, "receive RTM_GETNSID reply")
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return 0, errors.Wrap(err, "parse RTM_GETNSID reply")
	}
	for _, m := range msgs {
		switch m.Header.Type {
		case unix.NLMSG_ERROR:
			if len(m.Data) < 4 {
				return 0, errors.New("short netlink error")
			}
			if code := int32(ne.Uint32(m.Data[0:4])); code != 0 {
				return 0, errors.Wrap(syscall.Errno(-code), "RTM_GETNSID")
			}
		case unix.RTM_NEWNSID:
			if len(m.Data) < 4 {
				return 0, errors.New("short RTM_NEWNSID")
			}
			if v, ok := nestedAttr(m.Data[4:], unix.NETNSA_NSID); ok && len(v) >= 4 {
				return int(int32(ne.Uint32(v))), nil
			}
			return nsidNotAssigned, nil
		}
	}
	return 0, errors.New("no RTM_NEWNSID in reply")
}
