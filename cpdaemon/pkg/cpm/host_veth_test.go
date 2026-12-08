package cpm

import (
	"context"
	"net/netip"
	"testing"

	"github.com/pkg/errors"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Netis/cloud-probe/cpdaemon/pkg/cgroup"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/tool"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/worker"
)

const (
	cidA = "fd1ee18b554b3735ead545985936f5bb2b490b0f0264e94b415aa1b5418eb315"
	cidB = "0b5c4ce5e3a3f0a1c2b9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7"
)

func podTarget(name string, ifindex int, addrs ...string) tool.ContainerTarget {
	return tool.ContainerTarget{
		HostVeth: tool.HostVeth{Name: name, Ifindex: ifindex},
		PodAddrs: lo.Map(addrs, func(a string, _ int) netip.Addr { return netip.MustParseAddr(a) }),
	}
}

func greStrategy(containerIds ...string) StrategyEntry {
	return StrategyEntry{
		ContainerIds:      containerIds,
		PacketChannelType: PacketChannelType_GRE,
		Address:           "2.2.2.2",
	}
}

func buildHostVeth(t *testing.T, containers map[tool.ContainerNic]tool.ContainerTarget, strategies ...StrategyEntry) ([]*worker.TaskConfig, []error) {
	t.Helper()
	tb := &workerTaskBuilder{
		tool:     testTool{},
		targets:  NodeTargets{Containers: containers},
		hostVeth: true,
		buffSize: 8,
	}
	for _, s := range strategies {
		tb.addStrategy(s)
	}
	return tb.build()
}

func TestHostVethTask(t *testing.T) {
	eth0 := tool.ContainerNic{ContainerId: cidA, Nic: "eth0"}
	containers := map[tool.ContainerNic]tool.ContainerTarget{eth0: podTarget("vetha226a331", 236020, "10.244.1.5", "fd00::5")}

	t.Run("captures the host veth without a netns", func(t *testing.T) {
		tasks, warnings := buildHostVeth(t, containers, greStrategy("containerd://"+cidA))
		require.Empty(t, warnings)
		require.Len(t, tasks, 1)
		assert.Equal(t, "vetha226a331", tasks[0].Capturer.Libpcap.Interface)
		assert.Nil(t, tasks[0].Capturer.Libpcap.Netns)
		assert.Nil(t, tasks[0].ReqPattern)
	})

	t.Run("auto becomes the pod addresses", func(t *testing.T) {
		s := greStrategy(cidA)
		s.ReqPatternType = lo.ToPtr(ReqPatternType_AUTO)
		tasks, warnings := buildHostVeth(t, containers, s)
		require.Empty(t, warnings)
		assert.Equal(t, &worker.ReqPatternConfig{
			Type:   worker.ReqPatternType_CUSTOM,
			Custom: &worker.CustomReqPatternConfig{Pattern: "host 10.244.1.5 or host fd00::5"},
		}, tasks[0].ReqPattern)
	})

	t.Run("auto matches every pod address", func(t *testing.T) {
		// On a /32 CNI a VIP on the Pod's lo is given to eth0 too, and sorts before the Pod IP: matching only the
		// first address would drop the Pod's own traffic as of unknown direction.
		vip := map[tool.ContainerNic]tool.ContainerTarget{
			eth0: podTarget("vetha226a331", 236020, "10.96.0.100", "10.244.5.7", "fd00::5", "fd00::6"),
		}
		s := greStrategy(cidA)
		s.ReqPatternType = lo.ToPtr(ReqPatternType_AUTO)
		tasks, warnings := buildHostVeth(t, vip, s)
		require.Empty(t, warnings)
		assert.Equal(t, "host 10.96.0.100 or host 10.244.5.7 or host fd00::5 or host fd00::6",
			tasks[0].ReqPattern.Custom.Pattern)
	})

	t.Run("nic macros become the pod address", func(t *testing.T) {
		s := greStrategy(cidA)
		s.ReqPatternType = lo.ToPtr(ReqPatternType_CUSTOM)
		s.ReqPattern = lo.ToPtr("(host nic.eth0) and port 8011")
		s.Bpf = lo.ToPtr("not host nic.eth0x and host nic.eth0")
		_, warnings := buildHostVeth(t, containers, s)
		require.Len(t, warnings, 1, "nic.eth0x names another interface")
		assert.ErrorContains(t, warnings[0], "nic.eth0x")

		s.Bpf = lo.ToPtr("tcp and (host nic.eth0)")
		tasks, warnings := buildHostVeth(t, containers, s)
		require.Empty(t, warnings)
		assert.Equal(t, "(host 10.244.1.5) and port 8011", tasks[0].ReqPattern.Custom.Pattern)
		assert.Equal(t, "tcp and (host 10.244.1.5)", *tasks[0].Capturer.Libpcap.Bpf)
	})

	noAddr := map[tool.ContainerNic]tool.ContainerTarget{eth0: podTarget("vetha226a331", 236020)}

	t.Run("no pod address, auto gets no task", func(t *testing.T) {
		s := greStrategy(cidA)
		s.ReqPatternType = lo.ToPtr(ReqPatternType_AUTO)
		tasks, warnings := buildHostVeth(t, noAddr, s)
		assert.Empty(t, tasks)
		require.Len(t, warnings, 1)
		assert.ErrorContains(t, warnings[0], "no address")
	})

	t.Run("no pod address, a nic macro gets no task", func(t *testing.T) {
		s := greStrategy(cidA)
		s.Bpf = lo.ToPtr("tcp and host nic.eth0")
		tasks, warnings := buildHostVeth(t, noAddr, s)
		assert.Empty(t, tasks)
		require.Len(t, warnings, 1)
		assert.ErrorContains(t, warnings[0], "no address")
	})

	t.Run("no pod address, a strategy that needs none is captured", func(t *testing.T) {
		tasks, warnings := buildHostVeth(t, noAddr, greStrategy(cidA))
		require.Empty(t, warnings)
		require.Len(t, tasks, 1)
		assert.Equal(t, "vetha226a331", tasks[0].Capturer.Libpcap.Interface)
		assert.Nil(t, tasks[0].ReqPattern)

		s := greStrategy(cidA)
		s.ReqPatternType = lo.ToPtr(ReqPatternType_CUSTOM)
		s.ReqPattern = lo.ToPtr("host 10.0.0.1")
		s.Bpf = lo.ToPtr("tcp port 80")
		tasks, warnings = buildHostVeth(t, noAddr, s)
		require.Empty(t, warnings)
		require.Len(t, tasks, 1)
		assert.Equal(t, "host 10.0.0.1", tasks[0].ReqPattern.Custom.Pattern)
		assert.Equal(t, "tcp port 80", *tasks[0].Capturer.Libpcap.Bpf)
	})

	t.Run("unresolved and invalid ids warn", func(t *testing.T) {
		tasks, warnings := buildHostVeth(t, containers, greStrategy(cidB, "abc", cidA))
		assert.Len(t, tasks, 1)
		require.Len(t, warnings, 2)
		assert.ErrorContains(t, warnings[0], "host veth not resolved")
		assert.ErrorContains(t, warnings[1], "want 12 to 64 hex digits")
	})
}

func TestHostVethTask_oneTaskPerVethPerStrategy(t *testing.T) {
	// cidA and cidB are two containers of one Pod (or the old and new id of a restarted container).
	containers := map[tool.ContainerNic]tool.ContainerTarget{
		{ContainerId: cidA, Nic: "eth0"}: podTarget("vetha226a331", 236020, "10.244.1.5"),
		{ContainerId: cidB, Nic: "eth0"}: podTarget("vetha226a331", 236020, "10.244.1.5"),
	}
	s := greStrategy(cidA, cidB)
	s.ApiVersion = lo.ToPtr("v2")
	s.HasObservationTag = true
	s.ObservationDomainIds = []uint32{10, 20}
	s.ObservationPointIds = []uint8{1, 2}

	tasks, warnings := buildHostVeth(t, containers, s)
	require.Empty(t, warnings)
	require.Len(t, tasks, 1)

	other := greStrategy(cidB)
	other.Address = "3.3.3.3"
	tasks, warnings = buildHostVeth(t, containers, s, other)
	require.Empty(t, warnings)
	assert.Len(t, tasks, 2, "another strategy has its own output and keeps its task")
}

func TestHostVethTask_observationIndexSkipsUnresolved(t *testing.T) {
	containers := map[tool.ContainerNic]tool.ContainerTarget{
		{ContainerId: cidB, Nic: "eth0"}: podTarget("vethb", 501, "10.244.1.6"),
	}
	s := greStrategy(cidA, cidB)
	s.PacketChannelType = PacketChannelType_VXLAN
	s.ApiVersion = lo.ToPtr("v2")
	s.HasObservationTag = true
	s.ObservationDomainIds = []uint32{10, 20}
	s.ObservationPointIds = []uint8{1, 2}

	tasks, _ := buildHostVeth(t, containers, s)
	require.Len(t, tasks, 1)
	want := Vni2Tag{ObservationDomainId: 20, ObservationPointId: 2}.Encode()
	assert.Equal(t, want, *tasks[0].Outputs[0].Vxlan.Vni2, "cidB keeps index 1 although cidA got no task")
}

func TestHostVethTask_ifindexInFingerprint(t *testing.T) {
	eth0 := tool.ContainerNic{ContainerId: cidA, Nic: "eth0"}
	before, _ := buildHostVeth(t, map[tool.ContainerNic]tool.ContainerTarget{eth0: podTarget("cali1234", 100, "10.244.1.5")}, greStrategy(cidA))
	after, _ := buildHostVeth(t, map[tool.ContainerNic]tool.ContainerTarget{eth0: podTarget("cali1234", 101, "10.244.1.5")}, greStrategy(cidA))
	require.Len(t, before, 1)
	require.Len(t, after, 1)
	assert.Equal(t, before[0].Capturer, after[0].Capturer, "cpworker gets the same config")
	assert.NotEqual(t, *before[0].Fingerprint, *after[0].Fingerprint, "a veth recreated under its name replaces the task")
}

// resolveFn returns a ResolveContainerTargets that answers from targets and reports hostVeths as present.
func resolveFn(targets map[tool.ContainerNic]tool.ContainerTarget, hostVeths ...tool.HostVeth) func([]tool.ContainerNic) (tool.ContainerResolution, error) {
	return func(reqs []tool.ContainerNic) (tool.ContainerResolution, error) {
		res := tool.ContainerResolution{Targets: map[tool.ContainerNic]tool.ContainerTarget{}, Errors: map[tool.ContainerNic]error{}, HostVeths: hostVeths}
		for _, r := range reqs {
			if t, ok := targets[r]; ok {
				res.Targets[r] = t
				res.HostVeths = append(res.HostVeths, t.HostVeth)
			} else {
				res.Errors[r] = tool.ErrContainerNotRunning
			}
		}
		return res, nil
	}
}

func TestSyncer_resolveContainers(t *testing.T) {
	eth0 := tool.ContainerNic{ContainerId: cidA, Nic: "eth0"}
	resp := &SyncStrategyResponse{Strategy: []StrategyEntry{greStrategy(cidA, "bad-id")}}
	prev := map[tool.ContainerNic]tool.ContainerTarget{eth0: podTarget("vetha226a331", 236020, "10.244.1.5")}

	s := newTestSyncer(t, &testClient{}, &testWorkerManagerRecoder{}, SyncerConfig{})

	t.Run("a failed container keeps its veth while the veth exists", func(t *testing.T) {
		s.tool = testTool{resolve: resolveFn(nil, prev[eth0].HostVeth)}
		assert.Equal(t, prev, s.resolveContainers(resp, prev))
	})
	t.Run("a veth recreated under its name is not kept", func(t *testing.T) {
		s.tool = testTool{resolve: resolveFn(nil, tool.HostVeth{Name: "vetha226a331", Ifindex: 999})}
		assert.Empty(t, s.resolveContainers(resp, prev))
	})
	t.Run("a round that cannot run keeps everything", func(t *testing.T) {
		s.tool = testTool{resolve: func([]tool.ContainerNic) (tool.ContainerResolution, error) {
			return tool.ContainerResolution{}, errors.New("netlink down")
		}}
		assert.Equal(t, prev, s.resolveContainers(resp, prev))
	})
}

func updates(mgr *testWorkerManagerRecoder) []string {
	return lo.Filter(mgr.calls, func(c string, _ int) bool { return c == "Update" || c == "CreateIfDead" })
}

func TestSyncer_hostVethReconcile(t *testing.T) {
	eth0 := tool.ContainerNic{ContainerId: cidA, Nic: "eth0"}
	resp := &SyncStrategyResponse{Version: 1, Strategy: []StrategyEntry{greStrategy(cidA)}}
	mgr := &testWorkerManagerRecoder{}
	s := newTestSyncer(t, &testClient{}, mgr, SyncerConfig{})
	s.hostVeth = true
	ctx := context.Background()

	// Not running yet: the strategy applies with no target.
	targets := map[tool.ContainerNic]tool.ContainerTarget{}
	s.tool = testTool{resolve: resolveFn(targets)}
	require.NoError(t, s.applyStrategy(ctx, &SyncStrategyResult{Changed: true, Response: resp}))
	assert.Equal(t, []string{"Update"}, updates(mgr))
	assert.Empty(t, mgr.targets.Containers)

	unchanged := &SyncStrategyResult{Changed: false}
	require.NoError(t, s.applyStrategy(ctx, unchanged))
	assert.Equal(t, []string{"Update"}, updates(mgr), "nothing changed")

	// The container started: the next cycle picks it up without a new strategy version.
	targets[eth0] = podTarget("vetha226a331", 236020, "10.244.1.5")
	require.NoError(t, s.applyStrategy(ctx, unchanged))
	assert.Equal(t, []string{"Update", "Update"}, updates(mgr))
	assert.Equal(t, targets[eth0], mgr.targets.Containers[eth0])

	// Restarted behind the same veth: new pid, same tasks.
	restarted := targets[eth0]
	restarted.Pid = 4242
	targets[eth0] = restarted
	require.NoError(t, s.applyStrategy(ctx, unchanged))
	assert.Len(t, updates(mgr), 2)

	// Pod recreated: new veth.
	targets[eth0] = podTarget("vethbbbb", 236099, "10.244.1.9")
	require.NoError(t, s.applyStrategy(ctx, unchanged))
	assert.Len(t, updates(mgr), 3)
	assert.Equal(t, "vethbbbb", mgr.targets.Containers[eth0].Name)
}

func TestSyncer_containerNicDoesNotResolve(t *testing.T) {
	resp := &SyncStrategyResponse{Version: 1, Strategy: []StrategyEntry{greStrategy(cidA)}}
	mgr := &testWorkerManagerRecoder{}
	s := newTestSyncer(t, &testClient{}, mgr, SyncerConfig{})
	s.tool = testTool{resolve: func([]tool.ContainerNic) (tool.ContainerResolution, error) {
		t.Fatal("container_nic must not resolve host veths")
		return tool.ContainerResolution{}, nil
	}}
	ctx := context.Background()
	require.NoError(t, s.applyStrategy(ctx, &SyncStrategyResult{Changed: true, Response: resp}))
	require.NoError(t, s.applyStrategy(ctx, &SyncStrategyResult{Changed: false}))
	assert.Equal(t, []string{"Update"}, updates(mgr))
}

func TestWorkerConfig_containerCaptureMode(t *testing.T) {
	cfg := WorkerConfig{
		LogLevel:       "INFO",
		Control:        worker.ControlConfig{Type: "unix", Unix: &worker.ControlUnixConfig{Path: "x.sock"}},
		ExecutionModel: worker.EXECUTION_MODEL_RTC,
		Memory:         MemoryConfig{Policy: MemoryPolicyAutoNicBuffer},
		UpdatePolicy:   UpdatePolicyReload,
		CgroupCfg:      cgroup.CgroupCfg{Version: "auto"},
	}
	for _, mode := range []string{CaptureModeContainerNic, CaptureModeHostVeth} {
		cfg.ContainerCaptureMode = mode
		assert.NoError(t, cfg.Validate())
	}
	for _, mode := range []string{"hostveth", "netns"} {
		cfg.ContainerCaptureMode = mode
		assert.ErrorContains(t, cfg.Validate(), "container_capture_mode")
	}
}
