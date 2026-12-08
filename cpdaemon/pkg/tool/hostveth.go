package tool

import (
	"fmt"
	"net/netip"
	"syscall"

	"github.com/pkg/errors"
)

// ContainerNic is one capture target of a strategy: a container and one of its Pod's interfaces.
type ContainerNic struct {
	ContainerId string
	Nic         string
}

func (c ContainerNic) String() string { return c.ContainerId + "/" + c.Nic }

// HostVeth is the host side of a Pod interface's veth pair.
type HostVeth struct {
	Name    string
	Ifindex int
}

// ContainerTarget is where a ContainerNic is captured in host_veth mode.
type ContainerTarget struct {
	HostVeth
	// PodAddrs are the addresses of the Pod interface, IPv4 first.
	PodAddrs []netip.Addr

	// For the log only.
	PodUid string
	Pid    int
	Nsid   int
}

// ContainerResolution is one resolution round.
type ContainerResolution struct {
	Targets map[ContainerNic]ContainerTarget
	Errors  map[ContainerNic]error
	// HostVeths are the veths of the host netns when the round ran.
	HostVeths []HostVeth
}

var (
	// ErrContainerNotRunning means no process of the node is in the container's cgroup.
	ErrContainerNotRunning = errors.New("container not running")
	// ErrNoHostVeth means the container's netns has no veth peer in the host netns: a hostNetwork Pod, or a CNI
	// that does not use veth.
	ErrNoHostVeth = errors.New("no host veth")
	// ErrKernelUnsupported means the kernel has no RTM_GETNSID (mainline before 4.0 without a backport).
	ErrKernelUnsupported = errors.New("kernel does not support RTM_GETNSID")
)

// vethLink is a veth of the host netns as RTM_GETLINK reports it.
type vethLink struct {
	HostVeth
	PeerIfindex int // IFLA_LINK
	PeerNsid    int // IFLA_LINK_NETNSID, -1 when absent
}

// nsidNotAssigned is NETNSA_NSID_NOT_ASSIGNED.
const nsidNotAssigned = -1

// hostVethResolver maps containers to host veths with /proc and rtnetlink only: no runtime socket, no capability.
type hostVethResolver struct {
	procRoot string
	// listVeths dumps the veths of the host netns. It must run before nsidOfPid: the dump assigns an nsid to each
	// peer netns, RTM_GETNSID does not.
	listVeths func() ([]vethLink, error)
	// nsidOfPid returns the nsid, in the host netns, of the netns of pid, or nsidNotAssigned.
	nsidOfPid func(pid int) (int, error)
}

func newHostVethResolver() hostVethResolver {
	return hostVethResolver{procRoot: "/proc", listVeths: listVeths, nsidOfPid: nsidOfPid}
}

// ResolveContainerTargets finds the host veth of each request. An error is returned only when the round cannot
// run at all; per-request failures are in ContainerResolution.Errors.
func (Tool) ResolveContainerTargets(reqs []ContainerNic) (ContainerResolution, error) {
	return newHostVethResolver().resolve(reqs)
}

func (r hostVethResolver) resolve(reqs []ContainerNic) (ContainerResolution, error) {
	procs, err := scanContainerProcs(r.procRoot)
	if err != nil {
		return ContainerResolution{}, errors.WithMessage(err, "scan /proc")
	}
	veths, err := r.listVeths()
	if err != nil {
		return ContainerResolution{}, errors.WithMessage(err, "list host veths")
	}

	res := ContainerResolution{
		Targets: map[ContainerNic]ContainerTarget{},
		Errors:  map[ContainerNic]error{},
	}
	for _, v := range veths {
		res.HostVeths = append(res.HostVeths, v.HostVeth)
	}

	nicsOf := map[string][]string{}
	var ids []string
	for _, req := range reqs {
		if _, ok := nicsOf[req.ContainerId]; !ok {
			ids = append(ids, req.ContainerId)
		}
		nicsOf[req.ContainerId] = append(nicsOf[req.ContainerId], req.Nic)
	}
	for _, id := range ids {
		targets, errs, err := r.resolveContainer(procs, veths, id, nicsOf[id])
		if errors.Is(err, ErrKernelUnsupported) {
			return ContainerResolution{}, err
		}
		for _, nic := range nicsOf[id] {
			key := ContainerNic{ContainerId: id, Nic: nic}
			switch {
			case err != nil:
				res.Errors[key] = err
			case errs[nic] != nil:
				res.Errors[key] = errs[nic]
			default:
				res.Targets[key] = targets[nic]
			}
		}
	}
	return res, nil
}

// resolveContainer tries the container's processes in turn until one is in a netns with a host veth peer. A process
// may be in a netns of its own (a browser sandbox, a nested runtime), so the first process is not enough.
//
// A pid is a number, not a handle: once its process exits, the number may go to a process of another Pod, and
// asking it would give that Pod's veth and addresses to this container. So each pid must still be in the
// container's cgroup when it is first read, and must be the same process, same cgroup and start time, after
// everything about it has been read.
func (r hostVethResolver) resolveContainer(
	procs containerProcs,
	veths []vethLink,
	id string,
	nics []string,
) (map[string]ContainerTarget, map[string]error, error) {
	fullId, pids, err := procs.lookup(id)
	if err != nil {
		return nil, nil, err
	}
	if len(pids) == 0 {
		return nil, nil, ErrContainerNotRunning
	}

	for _, pid := range pids {
		before, err := readProcIdentity(r.procRoot, pid)
		if err != nil {
			continue // exited
		}
		if cid, _ := parseCgroupFile([]byte(before.cgroup)); cid != fullId {
			continue // exited since the scan, and the pid went to another process
		}
		nsid, err := r.nsidOfPid(pid)
		switch {
		case errors.Is(err, syscall.EOPNOTSUPP):
			return nil, nil, errors.WithStack(ErrKernelUnsupported)
		case err != nil || nsid == nsidNotAssigned:
			continue // ESRCH: exited
		}
		var peers []vethLink
		for _, v := range veths {
			if v.PeerNsid == nsid {
				peers = append(peers, v)
			}
		}
		if len(peers) == 0 {
			continue
		}
		targets, errs := r.matchNics(pid, nsid, peers, nics)
		if after, err := readProcIdentity(r.procRoot, pid); err != nil || after != before {
			continue // exited or reused while it was read
		}
		for nic, t := range targets {
			t.PodUid = procs.podUids[fullId]
			targets[nic] = t
		}
		return targets, errs, nil
	}
	return nil, nil, errors.WithMessagef(ErrNoHostVeth, "no process of the container is in a netns with a host veth (pids %v)", pids)
}

// matchNics picks, among the host veths whose peer is in the netns of pid, the one whose peer is each Pod
// interface. A Pod with several interfaces (Multus) has several such veths; a single-interface Pod is checked the
// same way.
func (r hostVethResolver) matchNics(
	pid, nsid int,
	peers []vethLink,
	nics []string,
) (map[string]ContainerTarget, map[string]error) {
	targets := map[string]ContainerTarget{}
	errs := map[string]error{}
	podIfs, err := readPodInterfaces(r.procRoot, pid)
	if err != nil {
		for _, nic := range nics {
			errs[nic] = errors.WithMessagef(err, "read interfaces of pid %d", pid)
		}
		return targets, errs
	}
	for _, nic := range nics {
		podIfindex, ok := podIfs[nic]
		if !ok {
			errs[nic] = errors.Errorf("pod has no interface %s (pid %d)", nic, pid)
			continue
		}
		var hit *vethLink
		for i := range peers {
			if peers[i].PeerIfindex == podIfindex {
				hit = &peers[i]
				break
			}
		}
		if hit == nil {
			errs[nic] = errors.WithMessagef(ErrNoHostVeth, "pod interface %s (ifindex %d) has no host veth peer",
				nic, podIfindex)
			continue
		}
		addrs, err := readPodAddrs(r.procRoot, pid, nic)
		if err != nil {
			errs[nic] = errors.WithMessagef(err, "read addresses of pod interface %s", nic)
			continue
		}
		targets[nic] = ContainerTarget{HostVeth: hit.HostVeth, PodAddrs: addrs, Pid: pid, Nsid: nsid}
	}
	return targets, errs
}

func (v HostVeth) String() string { return fmt.Sprintf("%s(%d)", v.Name, v.Ifindex) }
