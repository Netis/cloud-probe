package cpm

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Netis/cloud-probe/cpdaemon/pkg/cgroup"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/testutils"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/worker"
)

// An unprivileged container cannot write /sys/fs/cgroup. In host_veth mode the worker runs without the cpu limit;
// in container_nic mode it is stopped as before.
func TestWorkerManager_cgroupNotWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	newMgr := func(t *testing.T, mode string) *WorkerManager {
		dir := t.TempDir()
		cgroupRoot := filepath.Join(dir, "cgroup")
		require.NoError(t, os.Mkdir(cgroupRoot, 0o555))
		mgr := NewWorkerManager(
			WorkerConfig{
				PidFile:        filepath.Join(dir, "cpm-worker.pid"),
				ConfigFile:     filepath.Join(dir, "cpm-worker.json"),
				Executable:     "../worker/fakeworker",
				ExecutionModel: "rtc",
				Control: worker.ControlConfig{
					Type: "unix",
					Unix: &worker.ControlUnixConfig{Path: filepath.Join(dir, "cpm-worker.sock")},
				},
				CgroupCfg:    cgroup.CgroupCfg{Version: cgroup.VersionV2, Root: cgroupRoot, Hierarchy: "cloud-probe"},
				UpdatePolicy: UpdatePolicyRestart,
				Memory: MemoryConfig{
					Policy:         MemoryPolicyFixedNicBuffer,
					DefaultLimitMb: 256,
					Libpcap:        LibpcapMemConfig{FixedBufferSizeMb: 4},
				},
				ContainerCaptureMode: mode,
			},
			testTool{},
		)
		t.Cleanup(func() { mgr.Stop() })
		return mgr
	}
	var res SyncStrategyResponse
	require.NoError(t, testutils.LoadResultFromJSON("testdata/syncStrategy1.json", &res))
	res.CpuLimit = lo.ToPtr(0.5)
	ctx := context.Background()

	t.Run("host_veth runs without the limit", func(t *testing.T) {
		mgr := newMgr(t, CaptureModeHostVeth)
		_, err := mgr.Update(ctx, &res, "", NodeTargets{})
		require.NoError(t, err)
		alive, err := mgr.IsAlive(ctx)
		require.NoError(t, err)
		assert.True(t, alive)
	})
	t.Run("netns stops the worker", func(t *testing.T) {
		mgr := newMgr(t, CaptureModeContainerNic)
		_, err := mgr.Update(ctx, &res, "", NodeTargets{})
		require.Error(t, err)
		alive, err := mgr.IsAlive(ctx)
		require.NoError(t, err)
		assert.False(t, alive)
	})
}
