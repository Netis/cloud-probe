package tool

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pkg/errors"
)

// The leaf cgroup of a container is "<prefix>-<id>.scope" under the systemd driver and "<id>" (or "crio-<id>")
// under the cgroupfs driver. CRI-O's "crio-conmon-<id>.scope" holds conmon, which stays in the host netns, so it
// must not match.
var containerCgroupPrefixes = []string{"docker-", "cri-containerd-", "crio-"}

const fullContainerIdLen = 64

// IsContainerId reports whether id is a container id as runtimes write it into cgroup paths, full (64) or short
// (at least 12) lower-case hex. Shorter ids would prefix-match containers of other Pods.
func IsContainerId(id string) bool {
	if len(id) < 12 || len(id) > fullContainerIdLen {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// cgroupSegmentContainerId returns the container id a cgroup path segment names, or "".
func cgroupSegmentContainerId(seg string) string {
	id := strings.TrimSuffix(seg, ".scope")
	for _, p := range containerCgroupPrefixes {
		if strings.HasPrefix(id, p) {
			id = id[len(p):]
			break
		}
	}
	if len(id) != fullContainerIdLen || !IsContainerId(id) {
		return ""
	}
	return id
}

// cgroupPodUid returns the Pod UID a cgroup path segment names ("pod<uid>" or "kubepods-...-pod<uid>.slice"), or "".
func cgroupPodUid(seg string) string {
	i := strings.LastIndex(seg, "pod")
	if i == -1 {
		return ""
	}
	uid := strings.TrimSuffix(seg[i+3:], ".slice")
	uid = strings.ReplaceAll(uid, "_", "-")
	if len(uid) != 36 {
		return ""
	}
	return uid
}

// parseCgroupFile returns the container id and Pod UID in a /proc/<pid>/cgroup file. Paths are compared segment by
// segment because a process in a private cgroup namespace sees others' paths prefixed with "/../..".
func parseCgroupFile(data []byte) (containerId, podUid string) {
	for line := range strings.SplitSeq(string(data), "\n") {
		// hierarchy-ID:controller-list:cgroup-path
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		for seg := range strings.SplitSeq(parts[2], "/") {
			if id := cgroupSegmentContainerId(seg); id != "" {
				containerId = id
			}
			if uid := cgroupPodUid(seg); uid != "" {
				podUid = uid
			}
		}
		if containerId != "" {
			return containerId, podUid
		}
	}
	return "", ""
}

// containerProcs is the node's processes grouped by the container whose cgroup they are in.
type containerProcs struct {
	pids    map[string][]int // full container id -> pids, ascending
	podUids map[string]string
}

// scanContainerProcs reads every /proc/<pid>/cgroup once.
func scanContainerProcs(procRoot string) (containerProcs, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return containerProcs{}, errors.WithStack(err)
	}
	res := containerProcs{pids: map[string][]int{}, podUids: map[string]string{}}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "cgroup"))
		if err != nil {
			continue // exited
		}
		id, uid := parseCgroupFile(data)
		if id == "" {
			continue
		}
		res.pids[id] = append(res.pids[id], pid)
		if uid != "" {
			res.podUids[id] = uid
		}
	}
	for _, pids := range res.pids {
		slices.Sort(pids)
	}
	return res, nil
}

// lookup returns the full id and pids of id, which may be a short id.
func (c containerProcs) lookup(id string) (string, []int, error) {
	if len(id) == fullContainerIdLen {
		return id, c.pids[id], nil
	}
	var full string
	for k := range c.pids {
		if !strings.HasPrefix(k, id) {
			continue
		}
		if full != "" {
			return "", nil, errors.Errorf("short container id %s is ambiguous", id)
		}
		full = k
	}
	return full, c.pids[full], nil
}

// procIdentity is what tells a process from a later one that reuses its pid.
type procIdentity struct {
	cgroup    string
	startTime string
}

func readProcIdentity(procRoot string, pid int) (procIdentity, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid))
	cg, err := os.ReadFile(filepath.Join(dir, "cgroup"))
	if err != nil {
		return procIdentity{}, errors.WithStack(err)
	}
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return procIdentity{}, errors.WithStack(err)
	}
	// comm, in parentheses, may contain spaces: count fields after the last ')'. starttime is field 22, the 20th
	// after "pid (comm)".
	i := bytes.LastIndexByte(stat, ')')
	if i == -1 {
		return procIdentity{}, errors.Errorf("malformed %s/stat", dir)
	}
	fields := strings.Fields(string(stat[i+1:]))
	if len(fields) < 20 {
		return procIdentity{}, errors.Errorf("malformed %s/stat", dir)
	}
	return procIdentity{cgroup: string(cg), startTime: fields[19]}, nil
}

// podInterfaces maps the interface names of a netns to their ifindex, from /proc/<pid>/net/igmp and if_inet6. Both
// are world-readable and render the netns of pid.
func readPodInterfaces(procRoot string, pid int) (map[string]int, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "net")
	res := map[string]int{}
	igmp, igmpErr := os.ReadFile(filepath.Join(dir, "igmp"))
	if igmpErr == nil {
		parseIgmp(igmp, res)
	}
	inet6, inet6Err := os.ReadFile(filepath.Join(dir, "if_inet6"))
	if inet6Err == nil {
		for _, a := range parseIfInet6(inet6) {
			if _, ok := res[a.ifname]; !ok {
				res[a.ifname] = a.ifindex
			}
		}
	}
	if igmpErr != nil && inet6Err != nil {
		return nil, errors.WithStack(igmpErr)
	}
	return res, nil
}

// parseIgmp reads the "Idx Device : ..." lines of /proc/net/igmp.
func parseIgmp(data []byte, out map[string]int) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] < '0' || line[0] > '9' {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		idx, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		// "%d\t%-10s: ..." glues the colon to names of 10 or more characters.
		name := strings.TrimSuffix(fields[1], ":")
		out[name] = idx
	}
}

type inet6Addr struct {
	addr    netip.Addr
	ifindex int
	ifname  string
}

// parseIfInet6 reads /proc/net/if_inet6: address, ifindex, prefix length, scope, flags, name; numbers in hex.
func parseIfInet6(data []byte) []inet6Addr {
	var res []inet6Addr
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		raw, err := hex.DecodeString(f[0])
		if err != nil || len(raw) != 16 {
			continue
		}
		idx, err := strconv.ParseInt(f[1], 16, 32)
		if err != nil {
			continue
		}
		res = append(res, inet6Addr{addr: netip.AddrFrom16([16]byte(raw)), ifindex: int(idx), ifname: f[5]})
	}
	return res
}

// parseFibTrieLocal returns the local IPv4 addresses in /proc/net/fib_trie: the "|-- <addr>" leaves followed by a
// "/32 host LOCAL" entry.
func parseFibTrieLocal(data []byte) []netip.Addr {
	var res []netip.Addr
	var leaf netip.Addr
	for line := range strings.SplitSeq(string(data), "\n") {
		t := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(t, "|-- "); ok {
			leaf, _ = netip.ParseAddr(after)
			continue
		}
		if leaf.IsValid() && strings.HasPrefix(t, "/32 host LOCAL") && !slices.Contains(res, leaf) {
			res = append(res, leaf)
		}
	}
	return res
}

type ipv4Route struct {
	ifname string
	prefix netip.Prefix
}

// parseRoutes reads /proc/net/route: the directly connected (gateway 0) routes, and the interfaces of the default
// routes. Addresses and masks are in the kernel's byte order, which is network order read as a host integer.
func parseRoutes(data []byte) (links []ipv4Route, defaultIfs []string) {
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 8 {
			continue
		}
		dst, err1 := strconv.ParseUint(f[1], 16, 32)
		gw, err2 := strconv.ParseUint(f[2], 16, 32)
		mask, err3 := strconv.ParseUint(f[7], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if gw != 0 {
			if dst == 0 && mask == 0 && !slices.Contains(defaultIfs, f[0]) {
				defaultIfs = append(defaultIfs, f[0])
			}
			continue
		}
		var d, m [4]byte
		binary.LittleEndian.PutUint32(d[:], uint32(dst))
		binary.LittleEndian.PutUint32(m[:], uint32(mask))
		bits := 0
		for _, b := range m {
			for ; b&0x80 != 0; b <<= 1 {
				bits++
			}
		}
		links = append(links, ipv4Route{ifname: f[0], prefix: netip.PrefixFrom(netip.AddrFrom4(d), bits)})
	}
	return links, defaultIfs
}

// readPodAddrs returns the addresses of interface ifname in the netns of pid, IPv4 first. Loopback and link-local
// addresses are left out.
//
// IPv4 addresses come from fib_trie, which does not name the interface. Each is given to the interface of the
// longest connected route that holds it. An address no connected route holds is a /32, as Calico, Cilium and the
// AWS VPC CNI assign; it is given to the interface of the default route, provided that is a single interface that
// holds no address through a connected route itself. Otherwise it is given to no one: a wrong address would set a
// wrong direction rule without a warning, a missing one is reported.
func readPodAddrs(procRoot string, pid int, ifname string) ([]netip.Addr, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "net")
	var res []netip.Addr

	trie, err := os.ReadFile(filepath.Join(dir, "fib_trie"))
	if err != nil {
		return nil, errors.WithStack(err)
	}
	route, err := os.ReadFile(filepath.Join(dir, "route"))
	if err != nil {
		return nil, errors.WithStack(err)
	}
	links, defaultIfs := parseRoutes(route)
	addrs := slices.DeleteFunc(parseFibTrieLocal(trie), netip.Addr.IsLoopback)
	owners := make([]string, len(addrs))
	holders := map[string]bool{} // interfaces that hold an address through a connected route
	for i, addr := range addrs {
		bits := -1
		for _, r := range links {
			if r.prefix.Contains(addr) && r.prefix.Bits() > bits {
				owners[i], bits = r.ifname, r.prefix.Bits()
			}
		}
		holders[owners[i]] = true
	}
	fallback := slices.DeleteFunc(defaultIfs, func(i string) bool { return holders[i] })
	for i, addr := range addrs {
		if owners[i] == "" && len(fallback) == 1 {
			owners[i] = fallback[0]
		}
		if owners[i] == ifname {
			res = append(res, addr)
		}
	}

	// if_inet6 is absent when IPv6 is disabled.
	if inet6, err := os.ReadFile(filepath.Join(dir, "if_inet6")); err == nil {
		for _, a := range parseIfInet6(inet6) {
			if a.ifname == ifname && !a.addr.IsLoopback() && !a.addr.IsLinkLocalUnicast() {
				res = append(res, a.addr)
			}
		}
	}
	return res, nil
}
