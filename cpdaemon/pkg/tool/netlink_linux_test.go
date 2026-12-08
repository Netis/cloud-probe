package tool

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNetlink_realNetns builds a netns with a veth pair to the host netns and a process in it, then resolves the
// process's netns to the host veth with the real rtnetlink requests. Setting it up needs root and iproute2; the
// requests themselves need no capability, which the cluster tests check.
func TestNetlink_realNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a netns")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2")
	}

	suffix := fmt.Sprintf("%d", os.Getpid()%100000)
	ns, host, peer := "cptest"+suffix, "cpth"+suffix, "cptp"+suffix
	run := func(args ...string) {
		out, err := exec.Command("ip", args...).CombinedOutput()
		require.NoError(t, err, "ip %s: %s", strings.Join(args, " "), out)
	}
	run("netns", "add", ns)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	run("link", "add", host, "type", "veth", "peer", "name", peer)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", host).Run() })
	run("link", "set", peer, "netns", ns)
	run("-n", ns, "link", "set", peer, "name", "eth0")
	// Like a Pod's eth0: up with an address, so it is in /proc/net/igmp.
	run("-n", ns, "addr", "add", "10.254.254.2/24", "dev", "eth0")
	run("-n", ns, "link", "set", "eth0", "up")
	run("link", "set", host, "up")

	sleeper := exec.Command("ip", "netns", "exec", ns, "sleep", "60")
	require.NoError(t, sleeper.Start())
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	// ip netns exec execs sleep in place once it has entered the netns.
	require.Eventually(t, func() bool {
		comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", sleeper.Process.Pid))
		return strings.TrimSpace(string(comm)) == "sleep"
	}, 5*time.Second, 10*time.Millisecond)
	pid := sleeper.Process.Pid

	// Dump first: it assigns the peer netns an nsid.
	veths, err := listVeths()
	require.NoError(t, err)
	var hit *vethLink
	for i := range veths {
		if veths[i].Name == host {
			hit = &veths[i]
		}
	}
	require.NotNil(t, hit, "host veth %s not in the dump", host)
	assert.NotEqual(t, nsidNotAssigned, hit.PeerNsid)

	nsid, err := nsidOfPid(pid)
	require.NoError(t, err)
	assert.Equal(t, hit.PeerNsid, nsid)

	ifs, err := readPodInterfaces("/proc", pid)
	require.NoError(t, err)
	assert.Equal(t, hit.PeerIfindex, ifs["eth0"], "the veth's IFLA_LINK is the pod-side ifindex")

	addrs, err := readPodAddrs("/proc", pid, "eth0")
	require.NoError(t, err)
	require.NotEmpty(t, addrs)
	assert.Equal(t, "10.254.254.2", addrs[0].String())

	targets, errs, err := newHostVethResolver().resolveContainer(containerProcs{
		pids: map[string][]int{idA: {pid}},
	}, veths, idA, []string{"eth0"})
	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, host, targets["eth0"].Name)

	self, err := nsidOfPid(os.Getpid())
	require.NoError(t, err)
	assert.Equal(t, nsidNotAssigned, self, "the host netns has no nsid in itself, like a hostNetwork pod")
}
