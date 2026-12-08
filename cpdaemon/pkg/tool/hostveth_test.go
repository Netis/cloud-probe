package tool

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// podNet writes the /proc/<pid>/net files of a Pod with eth0 (ifindex 2, 10.244.1.5) and net1-longname (ifindex 3).
func (f fakeProc) podNet(pid int) {
	f.write(pid, "net/igmp", igmpPod)
	f.write(pid, "net/if_inet6", ifInet6Pod)
	f.write(pid, "net/fib_trie", fibTriePod)
	f.write(pid, "net/route", routePod)
}

// reuseOnRead turns /proc/<pid>/<name> into a FIFO: opening it to read blocks until reuse has run, then gives the
// file's former content. This puts a pid reuse exactly at the moment the resolver reads that file.
func (f fakeProc) reuseOnRead(t *testing.T, pid int, name string, reuse func()) {
	t.Helper()
	path := filepath.Join(f.root, strconv.Itoa(pid), name)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.Remove(path))
	require.NoError(t, syscall.Mkfifo(path, 0o644))
	done := make(chan struct{})
	go func() {
		defer close(done)
		w, err := os.OpenFile(path, os.O_WRONLY, 0) // blocks until the resolver opens it
		if err != nil {
			return
		}
		reuse()
		_, _ = w.Write(data)
		_ = w.Close()
	}()
	t.Cleanup(func() {
		// Unblock the writer if the resolver never read the file.
		if r, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			<-done
			_ = r.Close()
		}
	})
}

type fakeNetlink struct {
	veths  []vethLink
	nsids  map[int]int
	err    error
	onList func()        // runs inside listVeths, after the /proc scan
	onNsid func(pid int) // runs inside nsidOfPid
}

func (n *fakeNetlink) resolver(root string) hostVethResolver {
	return hostVethResolver{
		procRoot: root,
		listVeths: func() ([]vethLink, error) {
			if n.onList != nil {
				n.onList()
			}
			return n.veths, nil
		},
		nsidOfPid: func(pid int) (int, error) {
			if n.onNsid != nil {
				n.onNsid(pid)
			}
			if n.err != nil {
				return 0, n.err
			}
			nsid, ok := n.nsids[pid]
			if !ok {
				return 0, syscall.ESRCH
			}
			return nsid, nil
		},
	}
}

func veth(name string, ifindex, peerIfindex, peerNsid int) vethLink {
	return vethLink{HostVeth: HostVeth{Name: name, Ifindex: ifindex}, PeerIfindex: peerIfindex, PeerNsid: peerNsid}
}

func TestResolve(t *testing.T) {
	eth0 := ContainerNic{ContainerId: idA, Nic: "eth0"}

	t.Run("conmon and a sandboxed process are skipped", func(t *testing.T) {
		p := newFakeProc(t)
		p.process(10, "crio-conmon-"+idA+".scope", "90") // not indexed at all
		p.process(20, "crio-"+idA+".scope", "100")       // its own netns, no host veth peer
		p.process(30, "crio-"+idA+".scope", "100")
		p.podNet(30)
		n := &fakeNetlink{
			veths: []vethLink{veth("veth09d451ea", 196104, 2, 0), veth("vetha226a331", 236020, 2, 1)},
			nsids: map[int]int{10: nsidNotAssigned, 20: nsidNotAssigned, 30: 1},
		}
		res, err := n.resolver(p.root).resolve([]ContainerNic{eth0})
		require.NoError(t, err)
		assert.Empty(t, res.Errors)
		assert.Equal(t, ContainerTarget{
			HostVeth: HostVeth{Name: "vetha226a331", Ifindex: 236020},
			PodAddrs: []netip.Addr{netip.MustParseAddr("10.244.1.5"), netip.MustParseAddr("fd00::5")},
			PodUid:   "11111111-2222-3333-4444-555555555555",
			Pid:      30,
			Nsid:     1,
		}, res.Targets[eth0])
		assert.Len(t, res.HostVeths, 2)
	})

	t.Run("short id", func(t *testing.T) {
		p := newFakeProc(t)
		p.process(30, "docker-"+idA+".scope", "100")
		p.podNet(30)
		n := &fakeNetlink{veths: []vethLink{veth("vetha226a331", 236020, 2, 1)}, nsids: map[int]int{30: 1}}
		short := ContainerNic{ContainerId: idA[:12], Nic: "eth0"}
		res, err := n.resolver(p.root).resolve([]ContainerNic{short})
		require.NoError(t, err)
		assert.Equal(t, "vetha226a331", res.Targets[short].Name)
	})

	t.Run("several pod interfaces share an nsid, the pod ifindex picks the veth", func(t *testing.T) {
		p := newFakeProc(t)
		p.process(30, "crio-"+idA+".scope", "100")
		p.podNet(30)
		n := &fakeNetlink{
			veths: []vethLink{veth("vethnet1", 501, 3, 1), veth("vetheth0", 500, 2, 1)},
			nsids: map[int]int{30: 1},
		}
		net1 := ContainerNic{ContainerId: idA, Nic: "net1-longname"}
		net2 := ContainerNic{ContainerId: idA, Nic: "net2"}
		missing := ContainerNic{ContainerId: idA, Nic: "eth9"}
		res, err := n.resolver(p.root).resolve([]ContainerNic{eth0, net1, net2, missing})
		require.NoError(t, err)
		assert.Equal(t, HostVeth{Name: "vetheth0", Ifindex: 500}, res.Targets[eth0].HostVeth)
		assert.Equal(t, HostVeth{Name: "vethnet1", Ifindex: 501}, res.Targets[net1].HostVeth)
		assert.ErrorIs(t, res.Errors[net2], ErrNoHostVeth, "net2 (ifindex 4) has no host veth peer")
		assert.ErrorContains(t, res.Errors[missing], "no interface eth9")
	})

	t.Run("hostNetwork pod", func(t *testing.T) {
		p := newFakeProc(t)
		p.process(30, "crio-"+idA+".scope", "100")
		n := &fakeNetlink{veths: []vethLink{veth("vetha226a331", 236020, 2, 1)}, nsids: map[int]int{30: nsidNotAssigned}}
		res, err := n.resolver(p.root).resolve([]ContainerNic{eth0})
		require.NoError(t, err)
		assert.ErrorIs(t, res.Errors[eth0], ErrNoHostVeth)
	})

	t.Run("container not running", func(t *testing.T) {
		p := newFakeProc(t)
		n := &fakeNetlink{}
		res, err := n.resolver(p.root).resolve([]ContainerNic{eth0})
		require.NoError(t, err)
		assert.ErrorIs(t, res.Errors[eth0], ErrContainerNotRunning)
	})

	t.Run("a pid reused while asked is dropped", func(t *testing.T) {
		p := newFakeProc(t)
		p.process(30, "crio-"+idA+".scope", "100")
		p.podNet(30)
		n := &fakeNetlink{veths: []vethLink{veth("vetha226a331", 236020, 2, 1)}, nsids: map[int]int{30: 1}}
		n.onNsid = func(pid int) { p.process(pid, "crio-"+idA+".scope", "200") }
		res, err := n.resolver(p.root).resolve([]ContainerNic{eth0})
		require.NoError(t, err)
		assert.ErrorIs(t, res.Errors[eth0], ErrNoHostVeth)
	})

	t.Run("a pid another container took after the scan is skipped", func(t *testing.T) {
		// The scan saw pid 30 in container A. Before it is asked, it exits and its pid goes to a process of
		// container B, in Pod B's netns: asking pid 30 would give Pod B's veth to container A.
		p := newFakeProc(t)
		p.process(30, "crio-"+idA+".scope", "100")
		p.process(40, "crio-"+idA+".scope", "100")
		p.podNet(40)
		n := &fakeNetlink{
			veths: []vethLink{veth("vetha226a331", 236020, 2, 1), veth("vethpodb", 236030, 2, 2)},
			nsids: map[int]int{30: 2, 40: 1},
		}
		n.onList = func() {
			p.process(30, "crio-"+idB+".scope", "200")
			p.podNet(30)
		}
		res, err := n.resolver(p.root).resolve([]ContainerNic{eth0})
		require.NoError(t, err)
		require.Empty(t, res.Errors)
		assert.Equal(t, "vetha226a331", res.Targets[eth0].Name)
		assert.Equal(t, 40, res.Targets[eth0].Pid)
	})

	t.Run("a pid reused while its net files are read is dropped", func(t *testing.T) {
		// Pid 30 is container A's when it is asked, and is reused while its /proc/30/net files are read: the
		// addresses read may be another Pod's.
		p := newFakeProc(t)
		p.process(30, "crio-"+idA+".scope", "100")
		p.podNet(30)
		p.process(40, "crio-"+idA+".scope", "100")
		p.podNet(40)
		p.reuseOnRead(t, 30, "net/igmp", func() { p.process(30, "crio-"+idA+".scope", "200") })
		n := &fakeNetlink{veths: []vethLink{veth("vetha226a331", 236020, 2, 1)}, nsids: map[int]int{30: 1, 40: 1}}
		res, err := n.resolver(p.root).resolve([]ContainerNic{eth0})
		require.NoError(t, err)
		require.Empty(t, res.Errors)
		assert.Equal(t, 40, res.Targets[eth0].Pid, "pid 30 changed while its net files were read")
	})

	t.Run("kernel without RTM_GETNSID", func(t *testing.T) {
		p := newFakeProc(t)
		p.process(30, "crio-"+idA+".scope", "100")
		n := &fakeNetlink{err: errors.Wrap(syscall.EOPNOTSUPP, "RTM_GETNSID")}
		_, err := n.resolver(p.root).resolve([]ContainerNic{eth0})
		assert.ErrorIs(t, err, ErrKernelUnsupported)
	})
}
