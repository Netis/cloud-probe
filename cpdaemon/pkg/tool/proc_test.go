package tool

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	idA = "fd1ee18b554b3735ead545985936f5bb2b490b0f0264e94b415aa1b5418eb315"
	idB = "0b5c4ce5e3a3f0a1c2b9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7"
)

func TestIsContainerId(t *testing.T) {
	assert.True(t, IsContainerId(idA))
	assert.True(t, IsContainerId(idA[:12]))
	assert.False(t, IsContainerId(idA[:11]), "too short, would prefix-match other containers")
	assert.False(t, IsContainerId(idA+"0"))
	assert.False(t, IsContainerId("FD1EE18B554B"), "runtimes write lower case")
	assert.False(t, IsContainerId("not-a-container"))
	assert.False(t, IsContainerId(""))
}

func TestParseCgroupFile(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		wantId  string
		wantPod string
	}{
		{
			name: "docker systemd v1",
			data: "12:memory:/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod3f6d9d94_0bb2_49b2_bc00_4c52828891ba.slice/docker-" + idA + ".scope\n" +
				"11:pids:/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod3f6d9d94_0bb2_49b2_bc00_4c52828891ba.slice/docker-" + idA + ".scope\n",
			wantId:  idA,
			wantPod: "3f6d9d94-0bb2-49b2-bc00-4c52828891ba",
		},
		{
			name:    "containerd systemd",
			data:    "4:cpu,cpuacct:/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod11111111_2222_3333_4444_555555555555.slice/cri-containerd-" + idA + ".scope\n",
			wantId:  idA,
			wantPod: "11111111-2222-3333-4444-555555555555",
		},
		{
			name:    "cgroupfs driver",
			data:    "4:cpu,cpuacct:/kubepods/burstable/pod11111111-2222-3333-4444-555555555555/" + idA + "\n",
			wantId:  idA,
			wantPod: "11111111-2222-3333-4444-555555555555",
		},
		{
			name:    "cri-o v2 in a private cgroup namespace",
			data:    "0::/../../kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod11111111_2222_3333_4444_555555555555.slice/crio-" + idA + ".scope\n",
			wantId:  idA,
			wantPod: "11111111-2222-3333-4444-555555555555",
		},
		{
			name: "cri-o conmon does not match",
			data: "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod11111111_2222_3333_4444_555555555555.slice/crio-conmon-" + idA + ".scope\n",
		},
		{
			name: "host process",
			data: "0::/system.slice/sshd.service\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, pod := parseCgroupFile([]byte(tt.data))
			assert.Equal(t, tt.wantId, id)
			assert.Equal(t, tt.wantPod, pod)
		})
	}
}

// fakeProc writes /proc/<pid> files under a temporary root.
type fakeProc struct {
	t    *testing.T
	root string
}

func newFakeProc(t *testing.T) fakeProc {
	return fakeProc{t: t, root: t.TempDir()}
}

func (f fakeProc) write(pid int, name, data string) {
	path := filepath.Join(f.root, strconv.Itoa(pid), name)
	require.NoError(f.t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(f.t, os.WriteFile(path, []byte(data), 0o644))
}

// process writes a process in the cgroup of container id with the given start time.
func (f fakeProc) process(pid int, cgroupLeaf string, startTime string) {
	f.write(pid, "cgroup", "0::/kubepods.slice/kubepods-pod11111111_2222_3333_4444_555555555555.slice/"+cgroupLeaf+"\n")
	f.write(pid, "stat", strconv.Itoa(pid)+" (my proc) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 "+startTime+" 0 0\n")
}

func TestScanContainerProcs(t *testing.T) {
	p := newFakeProc(t)
	p.process(300, "crio-"+idA+".scope", "100")
	p.process(20, "crio-"+idA+".scope", "100")
	p.process(10, "crio-conmon-"+idA+".scope", "90")
	p.process(40, "cri-containerd-"+idB+".scope", "100")
	require.NoError(t, os.MkdirAll(filepath.Join(p.root, "self"), 0o755))

	procs, err := scanContainerProcs(p.root)
	require.NoError(t, err)
	assert.Equal(t, map[string][]int{idA: {20, 300}, idB: {40}}, procs.pids)
	assert.Equal(t, "11111111-2222-3333-4444-555555555555", procs.podUids[idA])

	full, pids, err := procs.lookup(idA[:12])
	require.NoError(t, err)
	assert.Equal(t, idA, full)
	assert.Equal(t, []int{20, 300}, pids)

	_, pids, err = procs.lookup("aaaaaaaaaaaa")
	require.NoError(t, err)
	assert.Empty(t, pids)

	procs.pids[idA[:60]+"ffff"] = []int{50}
	_, _, err = procs.lookup(idA[:12])
	assert.ErrorContains(t, err, "ambiguous")
}

func TestReadProcIdentity(t *testing.T) {
	p := newFakeProc(t)
	p.process(20, "crio-"+idA+".scope", "12345")
	id, err := readProcIdentity(p.root, 20)
	require.NoError(t, err)
	assert.Equal(t, "12345", id.startTime, "comm with a space must not shift the fields")
}

const igmpPod = `Idx	Device    : Count Querier	Group    Users Timer	Reporter
1	lo        :     1      V3
				010000E0     1 0:00000000		0
2	eth0      :     1      V3
				010000E0     1 0:00000000		0
3	net1-longname:     1      V3
				010000E0     1 0:00000000		0
`

const ifInet6Pod = `00000000000000000000000000000001 01 80 10 80       lo
fe80000000000000a8c0fffe0a0b0c0d 02 40 20 80     eth0
fd000000000000000000000000000005 02 40 00 00     eth0
fe80000000000000a8c0fffe0a0b0c0e 04 40 20 80     net2
`

// The Pod has eth0 10.244.1.5/24 and net1-longname 192.168.50.7/24.
const fibTriePod = `Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.244.1.0/24 2 0 2
        |-- 10.244.1.0
           /32 link BROADCAST
           /24 link UNICAST
        |-- 10.244.1.5
           /32 host LOCAL
     +-- 192.168.50.0/24 2 0 2
        |-- 192.168.50.7
           /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 5
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.1
           /32 host LOCAL
     |-- 10.244.1.5
        /32 host LOCAL
`

const routePod = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0101F40A	0003	0	0	0	00000000	0	0	0
eth0	0001F40A	00000000	0001	0	0	0	00FFFFFF	0	0	0
net1-longname	0032A8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
`

func TestReadPodInterfacesAndAddrs(t *testing.T) {
	p := newFakeProc(t)
	p.write(20, "net/igmp", igmpPod)
	p.write(20, "net/if_inet6", ifInet6Pod)
	p.write(20, "net/fib_trie", fibTriePod)
	p.write(20, "net/route", routePod)

	ifs, err := readPodInterfaces(p.root, 20)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"lo": 1, "eth0": 2, "net1-longname": 3, "net2": 4}, ifs)

	addrs, err := readPodAddrs(p.root, 20, "eth0")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.244.1.5"), netip.MustParseAddr("fd00::5")}, addrs,
		"IPv4 first; link-local left out")

	addrs, err = readPodAddrs(p.root, 20, "net1-longname")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.168.50.7")}, addrs)

	addrs, err = readPodAddrs(p.root, 20, "net2")
	require.NoError(t, err)
	assert.Empty(t, addrs, "only a link-local address")
}

func TestReadPodAddrs_noIPv6(t *testing.T) {
	p := newFakeProc(t)
	p.write(20, "net/fib_trie", fibTriePod)
	p.write(20, "net/route", routePod)
	addrs, err := readPodAddrs(p.root, 20, "eth0")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.244.1.5")}, addrs)
}

// Calico, Cilium and the AWS VPC CNI give the Pod eth0 10.244.5.7/32: the kernel adds no subnet route for a /32,
// and the Pod routes through a link-scope gateway, "default via 169.254.1.1 dev eth0" and "169.254.1.1 dev eth0".
const fibTrieSlash32 = `Main:
  +-- 0.0.0.0/0 3 0 4
     |-- 0.0.0.0
        /0 universe UNICAST
     |-- 169.254.1.1
        /32 link UNICAST
Local:
  +-- 0.0.0.0/0 3 0 5
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.1
           /32 host LOCAL
     |-- 10.244.5.7
        /32 host LOCAL
`

const routeSlash32 = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0101FEA9	0003	0	0	0	00000000	0	0	0
eth0	0101FEA9	00000000	0005	0	0	0	FFFFFFFF	0	0	0
`

func TestReadPodAddrs_slash32(t *testing.T) {
	p := newFakeProc(t)
	p.write(20, "net/fib_trie", fibTrieSlash32)
	p.write(20, "net/route", routeSlash32)
	addrs, err := readPodAddrs(p.root, 20, "eth0")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.244.5.7")}, addrs,
		"no connected route holds a /32 address: it belongs to the interface of the default route")
}

// eth0 10.244.5.7/32 as above, and a Multus net1-longname 192.168.50.7/24.
const fibTrieSlash32Multus = `Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     |-- 169.254.1.1
        /32 link UNICAST
     +-- 192.168.50.0/24 2 0 2
        |-- 192.168.50.0
           /24 link UNICAST
        |-- 192.168.50.7
           /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 5
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.1
           /32 host LOCAL
     |-- 10.244.5.7
        /32 host LOCAL
     |-- 192.168.50.7
        /32 host LOCAL
`

func TestReadPodAddrs_slash32Multus(t *testing.T) {
	tests := []struct {
		name     string
		route    string
		wantEth0 []netip.Addr
		wantNet1 []netip.Addr
	}{
		{
			// net1 also has a default route, but it holds its own address through a connected route: the /32 is
			// eth0's, whatever the metrics.
			name: "default routes on both",
			route: `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0101FEA9	0003	0	0	200	00000000	0	0	0
net1-longname	00000000	0132A8C0	0003	0	0	100	00000000	0	0	0
eth0	0101FEA9	00000000	0005	0	0	0	FFFFFFFF	0	0	0
net1-longname	0032A8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
`,
			wantEth0: []netip.Addr{netip.MustParseAddr("10.244.5.7")},
			wantNet1: []netip.Addr{netip.MustParseAddr("192.168.50.7")},
		},
		{
			// Multus moved the default route to net1. Nothing says the /32 is eth0's, and giving it to net1 would
			// set a wrong direction rule without a warning, so it is given to no one.
			name: "default route on net1 only",
			route: `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
net1-longname	00000000	0132A8C0	0003	0	0	0	00000000	0	0	0
eth0	0101FEA9	00000000	0005	0	0	0	FFFFFFFF	0	0	0
net1-longname	0032A8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
`,
			wantEth0: nil,
			wantNet1: []netip.Addr{netip.MustParseAddr("192.168.50.7")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newFakeProc(t)
			p.write(20, "net/fib_trie", fibTrieSlash32Multus)
			p.write(20, "net/route", tt.route)

			addrs, err := readPodAddrs(p.root, 20, "eth0")
			require.NoError(t, err)
			assert.Equal(t, tt.wantEth0, addrs)

			addrs, err = readPodAddrs(p.root, 20, "net1-longname")
			require.NoError(t, err)
			assert.Equal(t, tt.wantNet1, addrs)
		})
	}
}
