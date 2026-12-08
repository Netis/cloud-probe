package cpm

import (
	"reflect"
	"testing"

	"github.com/pkg/errors"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Netis/cloud-probe/cpdaemon/pkg/testutils"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/tool"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/worker"
)

type testTool struct {
	containerPids map[string]int
	kvmInstances  []string
	kvmInstNics   map[string][]string
	// resolve answers ResolveContainerTargets; nil resolves nothing.
	resolve func(reqs []tool.ContainerNic) (tool.ContainerResolution, error)
}

func (t testTool) ResolveContainerTargets(reqs []tool.ContainerNic) (tool.ContainerResolution, error) {
	if t.resolve == nil {
		return tool.ContainerResolution{}, nil
	}
	return t.resolve(reqs)
}

func (t testTool) GetContainerHostPid(containerId string) (int, error) {
	v, ok := t.containerPids[containerId]
	if !ok {
		return 0, errors.Errorf("container %s not found", containerId)
	}
	return v, nil
}

func (t testTool) GetKvmInstances() ([]string, error) {
	return t.kvmInstances, nil
}

func (t testTool) GetKvmInstanceNics(instanceName string) ([]string, error) {
	v, ok := t.kvmInstNics[instanceName]
	if !ok {
		return nil, errors.Errorf("instance %s not found", instanceName)
	}
	return v, nil
}

func Test_workerTaskBuilder_1(t *testing.T) {
	var res SyncStrategyResponse
	require.NoError(t, testutils.LoadResultFromJSON("testdata/syncStrategy1.json", &res))

	tb := &workerTaskBuilder{
		tool:       testTool{},
		daemonUUID: "796d506a-46a1-4f4e-bd9a-6075a49ac9f8",
		buffSize:   256,
	}
	for _, strategy := range res.Strategy {
		tb.addStrategy(strategy)
	}
	tasks, warnings := tb.build()
	assert.Len(t, warnings, 0)
	assert.Equal(t, []*worker.TaskConfig{
		{
			Fingerprint: lo.ToPtr("64393037-6336-6262-3137-333739363234"),
			Capturer: worker.CapturerConfig{
				Type: "libpcap",
				Libpcap: &worker.LibpcapConfig{
					Interface:    "eth0",
					Snaplen:      lo.ToPtr(65535),
					BufferSizeMB: lo.ToPtr[uint64](256),
					TimeoutMs:    lo.ToPtr(0),
				},
			},
			Outputs: []worker.OutputConfig{
				{
					Type: "zmq",
					Zmq: &worker.ZmqOutputConfig{
						Host:        "127.0.0.1",
						Port:        5555,
						Hwm:         lo.ToPtr(2000),
						Uuid:        "796d506a-46a1-4f4e-bd9a-6075a49ac9f8",
						HeartbeatMs: lo.ToPtr[int32](2000),
					},
				},
			},
		},
	}, tasks)
}

func Test_workerTaskBuilder_2(t *testing.T) {
	var res SyncStrategyResponse
	require.NoError(t, testutils.LoadResultFromJSON("testdata/syncStrategy2.json", &res))

	tb := &workerTaskBuilder{
		tool:       testTool{},
		daemonUUID: "796d506a-46a1-4f4e-bd9a-6075a49ac9f8",
		buffSize:   256,
	}
	for _, strategy := range res.Strategy {
		tb.addStrategy(strategy)
	}
	tasks, warnings := tb.build()
	assert.Len(t, warnings, 0)
	assert.Equal(t, []*worker.TaskConfig{
		{
			Fingerprint: lo.ToPtr("37303236-3865-3063-6331-353864396635"),
			ReqPattern: &worker.ReqPatternConfig{
				Type: "custom",
				Custom: &worker.CustomReqPatternConfig{
					Pattern: "host nic.eth0 and port 22",
				},
			},
			Capturer: worker.CapturerConfig{
				Type: "libpcap",
				Libpcap: &worker.LibpcapConfig{
					Interface:            "eth0",
					Snaplen:              lo.ToPtr(65535),
					Bpf:                  lo.ToPtr("host 10.1.1.1"),
					BufferSizeMB:         lo.ToPtr[uint64](256),
					TimeoutMs:            lo.ToPtr(0),
					NotFilterOutputHosts: lo.ToPtr(true),
				},
			},
			Outputs: []worker.OutputConfig{
				{
					Type:          "gre",
					RateLimitMbps: lo.ToPtr[uint64](256),
					Gre: &worker.GreOutputConfig{
						Host:       "2.2.2.2",
						ServiceTag: lo.ToPtr[uint32](3456),
						Pmtudisc:   lo.ToPtr("do"),
						BindDevice: lo.ToPtr("eth1"),
					},
				},
			},
		},
	}, tasks)
}

func Test_workerTaskBuilder_dedupFingerprint(t *testing.T) {
	// Two structurally-identical tasks (same capturer + outputs) must still get
	// distinct fingerprints, otherwise cpworker rejects the config with
	// "duplicate fingerprint". This reproduces the DaemonSet multi-instance case
	// where two tasks resolve to the same interface/output.
	newTask := func() *worker.TaskConfig {
		return &worker.TaskConfig{
			Capturer: worker.CapturerConfig{
				Type:    worker.CapturerType_Libpcap,
				Libpcap: &worker.LibpcapConfig{Interface: "eth0"},
			},
			Outputs: []worker.OutputConfig{
				{Type: worker.OutputType_Gre, Gre: &worker.GreOutputConfig{Host: "2.2.2.2"}},
			},
		}
	}

	tb := &workerTaskBuilder{tasks: []builtTask{{cfg: newTask()}, {cfg: newTask()}}}
	tasks, warnings := tb.build()

	assert.Len(t, warnings, 0)
	require.Len(t, tasks, 2)
	require.NotNil(t, tasks[0].Fingerprint)
	require.NotNil(t, tasks[1].Fingerprint)
	assert.NotEqual(t, *tasks[0].Fingerprint, *tasks[1].Fingerprint,
		"structurally identical tasks must receive distinct fingerprints")
}

func Test_parseStartup(t *testing.T) {
	type args struct {
		startup       string
		ignoreUnknown bool
	}
	tests := []struct {
		name    string
		args    args
		want    *startupArgs
		wantErr bool
	}{
		{
			args: args{
				startup: "",
			},
			want: &startupArgs{},
		},
		{
			args: args{
				startup: "-s 65535 -t 1000 -B eth1 -M do --zmq_hwm 1000 -p --cpu 2 --nofilter",
			},
			want: &startupArgs{
				Snaplen:     lo.ToPtr(65535),
				Timeout:     lo.ToPtr(1000),
				BindDevice:  lo.ToPtr("eth1"),
				Pmtudisc:    lo.ToPtr("do"),
				ZmqHwm:      lo.ToPtr(1000),
				Priority:    lo.ToPtr(true),
				CpuAffinity: lo.ToPtr(2),
				NoFilter:    lo.ToPtr(true),
			},
		},
		{
			args: args{
				startup: "--snaplen 65535 --timeout 1000 --bind_device eth1 --pmtudisc_option do --zmq_hwm 1000 --priority --cpu 2 --nofilter",
			},
			want: &startupArgs{
				Snaplen:     lo.ToPtr(65535),
				Timeout:     lo.ToPtr(1000),
				BindDevice:  lo.ToPtr("eth1"),
				Pmtudisc:    lo.ToPtr("do"),
				ZmqHwm:      lo.ToPtr(1000),
				Priority:    lo.ToPtr(true),
				CpuAffinity: lo.ToPtr(2),
				NoFilter:    lo.ToPtr(true),
			},
		},
		{
			args: args{
				startup: "--snaplen=65535 --timeout=1000 --bind_device=eth1 --pmtudisc_option=do --zmq_hwm=1000 --priority --cpu=2 --nofilter",
			},
			want: &startupArgs{
				Snaplen:     lo.ToPtr(65535),
				Timeout:     lo.ToPtr(1000),
				BindDevice:  lo.ToPtr("eth1"),
				Pmtudisc:    lo.ToPtr("do"),
				ZmqHwm:      lo.ToPtr(1000),
				Priority:    lo.ToPtr(true),
				CpuAffinity: lo.ToPtr(2),
				NoFilter:    lo.ToPtr(true),
			},
		},
		{
			args: args{
				startup: "--snaplen 65535 --unknown=xxx",
			},
			wantErr: true,
		},
		{
			args: args{
				startup:       "--snaplen 65535 --unknown=xxx",
				ignoreUnknown: true,
			},
			want: &startupArgs{
				Snaplen: lo.ToPtr(65535),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseStartup(tt.args.startup, tt.args.ignoreUnknown)
			if (err != nil) != tt.wantErr {
				t.Errorf("parseStartup() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseStartup() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_Vni2Tag(t *testing.T) {
	tag := Vni2Tag{
		ObservationDomainId:    23,
		ExtensionFlag:          1,
		ObservationPointId:     6,
		ResourcePointDirection: 0,
	}
	assert.Equal(t, uint32(6040), tag.Encode())

	tag = Vni2Tag{
		ObservationDomainId:    3568,
		ExtensionFlag:          0,
		ObservationPointId:     9,
		ResourcePointDirection: 0,
	}
	assert.Equal(t, uint32(913444), tag.Encode())
}

func Test_decodeContainerId(t *testing.T) {
	tests := []struct {
		name        string
		containerId string
		want        string
		want1       []string
	}{
		{
			containerId: "1234567890abcdef",
			want:        "1234567890abcdef",
			want1:       []string{"eth0"},
		},
		{
			containerId: "1234567890abcdef_eth1",
			want:        "1234567890abcdef",
			want1:       []string{"eth1"},
		},
		{
			containerId: "1234567890abcdef_eth0_eth1",
			want:        "1234567890abcdef",
			want1:       []string{"eth0", "eth1"},
		},
		{
			containerId: "docker://1234567890abcdef",
			want:        "1234567890abcdef",
			want1:       []string{"eth0"},
		},
		{
			containerId: "docker://1234567890abcdef_eth1",
			want:        "1234567890abcdef",
			want1:       []string{"eth1"},
		},
		{
			containerId: "docker://1234567890abcdef_eth0_eth1",
			want:        "1234567890abcdef",
			want1:       []string{"eth0", "eth1"},
		},
		{
			containerId: "containerd://1234567890abcdef",
			want:        "1234567890abcdef",
			want1:       []string{"eth0"},
		},
		{
			containerId: "containerd://1234567890abcdef_eth1",
			want:        "1234567890abcdef",
			want1:       []string{"eth1"},
		},
		{
			containerId: "containerd://1234567890abcdef_eth0_eth1",
			want:        "1234567890abcdef",
			want1:       []string{"eth0", "eth1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, got1 := decodeContainerId(tt.containerId)
			if got != tt.want {
				t.Errorf("decodeContainerId() got = %v, want %v", got, tt.want)
			}
			if !reflect.DeepEqual(got1, tt.want1) {
				t.Errorf("decodeContainerId() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}
