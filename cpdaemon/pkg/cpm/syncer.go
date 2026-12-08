package cpm

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/samber/lo"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"

	"github.com/Netis/cloud-probe/cpdaemon/pkg/memfuse"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/tool"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/version"
	"github.com/Netis/cloud-probe/cpgolib/cpworker"
	"github.com/Netis/cloud-probe/cpgolib/slogx"
)

type RegConfig struct {
	Name          string
	NodeName      string
	PlatformId    string
	DeployEnv     string
	Labels        []string
	IncludingNICs []string

	PodName   string
	Namespace string

	UuidFile string
	UuidGen  UuidGenConfig
}

func (c *RegConfig) Validate() error {
	if c.Name == "" {
		return errors.New("name is required")
	}
	if c.UuidFile == "" {
		return errors.New("uuid_file is required")
	}
	if c.PlatformId == "" {
		return errors.New("platform_id is required")
	}
	if !slices.Contains([]string{DeployEnv_INSTANCE, DeployEnv_HOST}, c.DeployEnv) {
		return errors.Errorf("deploy_env must be %s or %s", DeployEnv_INSTANCE, DeployEnv_HOST)
	}
	return nil
}

type SyncerConfig struct {
	RegCfg                         RegConfig
	RegRetryInterval               time.Duration
	SyncStrategyInterval           time.Duration
	SyncStrategyMaxRetries         int
	SyncMetricInterval             time.Duration
	StopWorkerAfterRegFailMuinutes int
	NicChangeDetectEnable          bool
	NicChangeDetectInterval        time.Duration
	MemFuse                        memfuse.Config
}

type Tool interface {
	GetContainerHostPid(containerId string) (int, error)
	ResolveContainerTargets(reqs []tool.ContainerNic) (tool.ContainerResolution, error)
	GetKvmInstances() ([]string, error)
	GetKvmInstanceNics(instanceName string) ([]string, error)
}

type IWorkerManager interface {
	CreateIfDead(ctx context.Context, resp *SyncStrategyResponse, daemonUUID string, targets NodeTargets) (*WorkerCreateResult, error)
	Update(ctx context.Context, resp *SyncStrategyResponse, daemonUUID string, targets NodeTargets) (*WorkerCreateResult, error)
	Stop() error
	Kill() error
	NicBufferTotalMb(resp *SyncStrategyResponse, activeInstances []string) (uint64, error)
	IsAlive(ctx context.Context) (bool, error)
	StartTime() time.Time
	Pid() int
	CollectStatsSummary(ctx context.Context) (cpworker.StatsSummary, error)
	SetLogger(lg *slog.Logger)
	SetStartGate(gate StartGate)
}

type Client interface {
	Register(ctx context.Context, req RegisterRequest) (*RegisterResponse, error)
	SyncStrategy(ctx context.Context, daemonId int64, version int32) (*SyncStrategyResult, error)
	SyncMetrics(ctx context.Context, daemonId int64, req SyncMetricsRequest) error
}

type StatsWithPid struct {
	pid   int
	stats cpworker.StatsSummary
}

type Syncer struct {
	client    Client
	workerMgr IWorkerManager
	tool      Tool
	cfg       SyncerConfig

	daemonUUID  string
	startTime   time.Time
	regNics     []NicEntry
	nicsChanged chan []NicEntry

	regResp              *RegisterResponse
	syncResp             *SyncStrategyResponse
	syncTargets          NodeTargets
	workerCreateWarnings []error
	bufferSizePerTask    uint64

	// hostVeth resolves containers to host veths (container_capture_mode host_veth).
	hostVeth        bool
	resolveLog      map[tool.ContainerNic]string
	resolveRoundErr string

	lastStats [2]StatsWithPid

	fuse              *memfuse.Fuse
	memReader         memfuse.MemReader
	defaultMemLimitMb uint64

	logBuf *SyncLogBuffer
	lg     *slog.Logger
	fuseLg *slog.Logger
}

func killOrphanWorker(workerCfg WorkerConfig) error {
	if workerCfg.PidFile == "" {
		return nil
	}
	data, err := os.ReadFile(workerCfg.PidFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return errors.WithStack(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return errors.WithStack(err)
	}
	p, err := process.NewProcess(int32(pid))
	switch {
	case errors.Is(err, process.ErrorProcessNotRunning):
		return nil
	case err != nil:
		return errors.WithStack(err)
	}
	cmdLineSlice, err := p.CmdlineSlice()
	if err != nil {
		return errors.WithStack(err)
	}
	if len(cmdLineSlice) == 0 || cmdLineSlice[0] != workerCfg.Executable {
		// A pid is reused only after the worker it named has exited, and the worker exited after
		// the pid file was written. A process created after the pid file is therefore not our worker.
		reused, err := startedAfterPidFile(p, workerCfg.PidFile)
		if err != nil {
			return err
		}
		if reused {
			slog.Default().Warn(
				"ignore stale pid file, pid reused by another process",
				slog.String("pid_file", workerCfg.PidFile),
				slog.Int("pid", pid),
				slog.String("cmdline", strings.Join(cmdLineSlice, " ")),
			)
			return nil
		}
		return errors.Errorf("unexpected command line: %s", strings.Join(cmdLineSlice, " "))
	}

	slog.Default().Info(
		"kill orphan worker",
		slog.Int("pid", pid),
		slog.String("cmdline", strings.Join(cmdLineSlice, " ")),
	)
	if err := p.Kill(); err != nil {
		return errors.WithStack(err)
	}
	return nil
}

func startedAfterPidFile(p *process.Process, pidFile string) (bool, error) {
	info, err := os.Stat(pidFile)
	if err != nil {
		return false, errors.WithStack(err)
	}
	createMs, err := p.CreateTime()
	if err != nil {
		return false, errors.WithStack(err)
	}
	return time.UnixMilli(createMs).After(info.ModTime()), nil
}

func NewSyncer(
	client *HttpClient,
	workerCfg WorkerConfig,
	tool tool.Tool,
	cfg SyncerConfig,
) (*Syncer, error) {
	if err := cfg.RegCfg.Validate(); err != nil {
		return nil, err
	}
	if err := workerCfg.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.MemFuse.Validate(); err != nil {
		return nil, err
	}

	// 只有在 cpdaemon 被kill时才会出现这种情况
	if err := killOrphanWorker(workerCfg); err != nil {
		return nil, errors.Wrap(err, "kill orphan worker error")
	}

	workerMgr := NewWorkerManager(workerCfg, tool)
	s, err := newSyncer(client, workerMgr, tool, cfg, workerCfg.Memory.DefaultLimitMb)
	if err != nil {
		return nil, err
	}
	s.hostVeth = workerCfg.ContainerCaptureMode == CaptureModeHostVeth
	return s, nil
}

func newSyncer(
	client Client,
	workerMgr IWorkerManager,
	tool Tool,
	cfg SyncerConfig,
	defaultMemLimitMb uint64,
) (*Syncer, error) {
	logBuf := &SyncLogBuffer{}
	lg := slog.New(slogx.Multiple(
		slog.Default().Handler(),
		&SyncLogHandler{w: logBuf, level: slog.LevelDebug},
	))
	workerMgr.SetLogger(lg)

	s := &Syncer{
		client:      client,
		workerMgr:   workerMgr,
		tool:        tool,
		cfg:         cfg,
		nicsChanged: make(chan []NicEntry),

		fuse:              memfuse.New(cfg.MemFuse),
		memReader:         memfuse.NewGopsutilReader(),
		defaultMemLimitMb: defaultMemLimitMb,

		logBuf: logBuf,
		lg:     lg.With(slogx.LoggerName("cpm.syncer")),
		fuseLg: lg.With(slogx.LoggerName("cpm.memfuse")),

		startTime: time.Now(),
	}
	workerMgr.SetStartGate(s.startGate)
	if err := s.init(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Syncer) init() error {
	if err := s.initUuid(); err != nil {
		return err
	}
	nics, err := s.getRegNics()
	if err != nil {
		return err
	}
	s.regNics = nics
	return nil
}

func (s *Syncer) initUuid() error {
	if _, err := os.Stat(s.cfg.RegCfg.UuidFile); os.IsNotExist(err) {
		uuidVal, err := s.cfg.RegCfg.UuidGen.Generate()
		if err != nil {
			return err
		}
		if err := os.WriteFile(s.cfg.RegCfg.UuidFile, []byte(uuidVal), 0o644); err != nil {
			return errors.Wrapf(err, "write uuid file %s", s.cfg.RegCfg.UuidFile)
		}
		s.daemonUUID = uuidVal
		return nil
	}

	b, err := os.ReadFile(s.cfg.RegCfg.UuidFile)
	if err != nil {
		return errors.Wrapf(err, "read uuid file %s", s.cfg.RegCfg.UuidFile)
	}
	uuidVal := strings.TrimSpace(string(b))
	if len(uuidVal) != 0 {
		s.daemonUUID = uuidVal
		return nil
	}

	uuidVal, err = s.cfg.RegCfg.UuidGen.Generate()
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.cfg.RegCfg.UuidFile, []byte(uuidVal), 0o644); err != nil {
		return errors.Wrapf(err, "write uuid file %s", s.cfg.RegCfg.UuidFile)
	}
	s.daemonUUID = uuidVal
	return nil
}

func (s *Syncer) getRegNics() ([]NicEntry, error) {
	nics, err := networkInterfaces()
	if err != nil {
		return nil, err
	}
	if len(s.cfg.RegCfg.IncludingNICs) > 0 {
		nics = lo.Filter(nics, func(nic NicEntry, _ int) bool {
			return lo.Contains(s.cfg.RegCfg.IncludingNICs, nic.Name)
		})
	}
	return nics, nil
}

func (s *Syncer) detectNicChange(ctx context.Context) {
	tm := time.NewTimer(s.cfg.NicChangeDetectInterval)
	defer tm.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tm.C:
			nics, err := s.getRegNics()
			if err != nil {
				s.lg.Error("get interfaces error", slogx.Error(err))
				tm.Reset(s.cfg.NicChangeDetectInterval)
				continue
			}
			// 忽略Index比较
			isEqual := func() bool {
				if len(s.regNics) != len(nics) {
					return false
				}
				v1 := slices.Clone(s.regNics)
				v2 := slices.Clone(nics)
				cmp := func(a, b NicEntry) int {
					return strings.Compare(a.Name, b.Name)
				}
				slices.SortFunc(v1, cmp)
				slices.SortFunc(v2, cmp)
				return slices.EqualFunc(v1, v2, func(a, b NicEntry) bool {
					return a.Name == b.Name &&
						a.Mac == b.Mac &&
						a.Flags == b.Flags &&
						a.Mtu == b.Mtu &&
						slices.Equal(a.InetAddresses, b.InetAddresses)
				})
			}()

			if !isEqual {
				s.lg.Info("interfaces changed, will re-register")
				s.nicsChanged <- nics
			}
			tm.Reset(s.cfg.NicChangeDetectInterval)
		}
	}
}

func (s *Syncer) resetSyncState() {
	s.syncResp = nil
	s.syncTargets = NodeTargets{}
	s.workerCreateWarnings = nil
	s.bufferSizePerTask = 0
}

func (s *Syncer) Run(ctx context.Context) error {
	if s.cfg.NicChangeDetectEnable {
		go s.detectNicChange(ctx)
	}

	for {
		err := s.registerLoop(ctx)
		switch {
		case errors.Is(err, context.Canceled):
			return nil
		case err != nil:
			// unreachable
			panic(err)
		}

		err = s.syncLoop(ctx)
		switch {
		case errors.Is(err, context.Canceled):
			return nil
		case err != nil:
			s.lg.Error("sync loop error, will re-register", slogx.Error(err))
		}
	}
}

func (s *Syncer) registerLoop(ctx context.Context) error {
	tm := time.NewTimer(0)
	defer tm.Stop()

	mins := s.cfg.StopWorkerAfterRegFailMuinutes
	startTime := time.Now()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tm.C:
			lg := s.lg.With(
				slog.String("pa_uuid", s.daemonUUID),
				slog.String("name", s.cfg.RegCfg.Name),
				slog.String("node_name", s.cfg.RegCfg.NodeName),
				slog.String("pod_name", s.cfg.RegCfg.PodName),
				slog.String("platform_id", s.cfg.RegCfg.PlatformId),
			)

			select {
			case nics := <-s.nicsChanged:
				s.regNics = nics
			default:
			}

			err := s.doRegister(ctx)
			if err == nil {
				lg.Info("register success", slog.Int64("daemonId", s.regResp.Id))
				return nil
			}

			if s.syncResp != nil && mins >= 0 && time.Since(startTime) > time.Duration(mins)*time.Minute {
				lg.Info("stop worker after register failed for a long time")
				if err := s.workerMgr.Stop(); err != nil {
					s.lg.Error("stop worker failed", slogx.Error(err))
				} else {
					s.resetSyncState()
				}
			}

			lg.Error("register loop error, will retry", slogx.Error(err))
			tm.Reset(s.cfg.RegRetryInterval)
		}
	}
}

func (s *Syncer) doRegister(ctx context.Context) error {
	res, err := s.client.Register(ctx, RegisterRequest{
		Name:               s.cfg.RegCfg.Name,
		UUID:               s.daemonUUID,
		NodeName:           s.cfg.RegCfg.NodeName,
		Namespace:          s.cfg.RegCfg.Namespace,
		PodName:            s.cfg.RegCfg.PodName,
		PlatformId:         s.cfg.RegCfg.PlatformId,
		ApiVersion:         ApiVersion_V1,
		SupportApiVersions: SupportApiVersions,
		DeployEnv:          s.cfg.RegCfg.DeployEnv,
		PaUUID:             s.daemonUUID,

		StartTimestamp:      s.startTime.Unix(),
		StartMicroTimestamp: s.startTime.UnixMicro() % 1e6,

		ClientVersion: version.Version,
		Labels: lo.Map(s.cfg.RegCfg.Labels, func(label string, _ int) LabelEntry {
			return LabelEntry{Value: label}
		}),
		NetworkInterfaces: s.regNics,
	})
	if err != nil {
		return err
	}

	// RegisterResponse.Id 是数据库自增的，注册时会校验是否是同一个采集器，如果是同一个就复用，如果是新的就自增
	// 采集器注册包不同平台的唯一标识
	// 1. 云平台(PlatformId + PaUUID)
	// 2. k8s daemonset(PlatformId + NodeName)
	// 3. k8s deployment(PlatformId + PodName)
	s.regResp = res
	if s.syncResp != nil && s.regResp.Id != s.syncResp.DaemonId {
		s.lg.Info("stop worker when daemon id changed")
		if err := s.workerMgr.Stop(); err != nil {
			s.lg.Error("stop worker failed", slogx.Error(err))
		}
		s.resetSyncState()
		if state := s.fuse.State(); state != memfuse.Disabled {
			s.fuseLg.Info("memory fuse reset, daemon id changed", slog.String("state_before", state.String()))
		}
		s.fuse.Reset()
	}
	return nil
}

func (s *Syncer) syncLoop(ctx context.Context) error {
	strategyTimer := time.NewTimer(0)
	defer strategyTimer.Stop()

	metricTimer := time.NewTimer(s.cfg.SyncMetricInterval)
	defer metricTimer.Stop()

	otherTimer := time.NewTimer(time.Minute)
	defer otherTimer.Stop()

	fuseTicker := time.NewTicker(s.cfg.MemFuse.CheckInterval)
	defer fuseTicker.Stop()

	syncStrategyFailCount := 0
	for {
		select {
		case <-ctx.Done():
			if err := s.workerMgr.Stop(); err != nil {
				s.lg.Error("stop worker failed", slogx.Error(err))
			}
			return ctx.Err()
		case <-strategyTimer.C:
			var lastVersion int32
			if s.syncResp != nil {
				lastVersion = s.syncResp.Version
			}

			res, err := s.client.SyncStrategy(ctx, s.regResp.Id, lastVersion)
			if err != nil {
				if syncStrategyFailCount >= s.cfg.SyncStrategyMaxRetries {
					return err
				}
				syncStrategyFailCount++
				s.lg.Error(
					"sync strategy failed, will retry",
					slog.Int("fail_count", syncStrategyFailCount),
					slogx.Error(err),
				)
			} else {
				syncStrategyFailCount = 0
				if err := s.applyStrategy(ctx, res); err != nil {
					s.lg.Error("apply strategy failed", slogx.Error(err))
				}
			}

			strategyTimer.Reset(s.cfg.SyncStrategyInterval)
		case <-metricTimer.C:
			s.syncMetric(ctx)
			s.logTaskStats()
			metricTimer.Reset(s.cfg.SyncMetricInterval)
		case <-fuseTicker.C:
			s.onFuseTick(ctx)
		case <-otherTimer.C:
			for _, warning := range s.workerCreateWarnings {
				s.lg.Warn(warning.Error())
			}
		case nics := <-s.nicsChanged:
			s.regNics = nics
			s.lg.Info("interfaces changed, exit syncLoop and enter registerLoop")
			return nil
		}
	}
}

func (s *Syncer) applyStrategy(ctx context.Context, res *SyncStrategyResult) error {
	if !res.Changed {
		s.lg.Info("strategy unchanged")
		if state := s.fuse.State(); state == memfuse.Tripped || state == memfuse.Fused {
			return nil
		}
		alive, err := s.workerMgr.IsAlive(ctx)
		if err != nil {
			s.lg.Info("worker check alive failed", slogx.Error(err))
			return nil
		}
		if !alive && s.syncResp != nil {
			targets := s.resolveTargets(s.syncResp)
			numItems := s.syncResp.NumItems(targets.Instances)
			if numItems == 0 {
				return nil
			}

			s.lg.Info(
				"worker is not alive, will restart",
				slog.Int("numItems", numItems),
			)

			cr, err := s.workerMgr.CreateIfDead(ctx, s.syncResp, s.daemonUUID, targets)
			if s.refusedByFuse(ctx, err) {
				return nil
			}
			if err != nil {
				return err
			}
			s.workerCreateWarnings = cr.Warnings
			s.bufferSizePerTask = cr.BuffSizePerTask
			s.syncTargets = targets
			return nil
		}

		return s.updateIfTargetsChanged(ctx)
	}

	if !s.fuseAllowsStrategy(ctx, res.Response) {
		// Advance the version; the content waits for a clear.
		s.syncResp = res.Response
		return nil
	}

	targets := s.resolveTargets(res.Response)

	s.lg.Info(
		"strategy changed",
		slog.Int("version", int(res.Response.Version)),
		slog.Int("numItems", res.Response.NumItems(targets.Instances)),
	)
	if b, err := json.Marshal(res.Response); err == nil {
		s.lg.Debug("strategy", slog.String("strategy", string(b)))
	} else {
		s.lg.Debug("strategy", slog.Any("strategy", res.Response))
	}

	cr, err := s.workerMgr.Update(ctx, res.Response, s.daemonUUID, targets)
	if s.refusedByFuse(ctx, err) {
		// Advance the version; the content waits for a clear.
		s.syncResp = res.Response
		s.syncTargets = targets
		return nil
	}
	if err != nil {
		return err
	}
	s.syncResp = res.Response
	s.syncTargets = targets
	s.workerCreateWarnings = cr.Warnings
	s.bufferSizePerTask = cr.BuffSizePerTask
	return nil
}

// updateIfTargetsChanged updates the worker when what the unchanged strategy captures changed on the node: a KVM
// instance started or stopped, or, in host_veth mode, a container's host veth changed. It also retries the
// container interfaces that failed to resolve before.
func (s *Syncer) updateIfTargetsChanged(ctx context.Context) error {
	if s.syncResp == nil {
		return nil
	}

	targets := s.syncTargets
	instancesChanged := false
	if s.syncResp.HasInstances() {
		activeInstances, err := s.tool.GetKvmInstances()
		if err != nil {
			s.lg.Error("get active instances failed", slogx.Error(err))
		} else {
			instancesChanged = s.instancesChanged(activeInstances)
			targets.Instances = activeInstances
		}
	}
	containersChanged := false
	if s.hostVeth {
		targets.Containers = s.resolveContainers(s.syncResp, s.syncTargets.Containers)
		containersChanged = !sameCaptureTargets(s.syncTargets.Containers, targets.Containers)
	}
	if !instancesChanged && !containersChanged {
		return nil
	}

	s.lg.Info(
		"capture targets changed, will update worker",
		slog.Bool("instances_changed", instancesChanged),
		slog.Bool("containers_changed", containersChanged),
		slog.Int("numItems", s.syncResp.NumItems(targets.Instances)),
	)
	cr, err := s.workerMgr.Update(ctx, s.syncResp, s.daemonUUID, targets)
	if s.refusedByFuse(ctx, err) {
		return nil
	}
	if err != nil {
		return err
	}
	s.syncTargets = targets
	s.workerCreateWarnings = cr.Warnings
	s.bufferSizePerTask = cr.BuffSizePerTask
	return nil
}

func (s *Syncer) instancesChanged(activeInstances []string) bool {
	for _, strategy := range s.syncResp.Strategy {
		for _, instanceName := range strategy.InstanceNames {
			syncExists := slices.Contains(s.syncTargets.Instances, instanceName)
			currExists := slices.Contains(activeInstances, instanceName)
			if syncExists != currExists {
				return true
			}
		}
	}
	return false
}

// resolveTargets finds the capture targets of resp on the node.
func (s *Syncer) resolveTargets(resp *SyncStrategyResponse) NodeTargets {
	var targets NodeTargets
	if resp.HasInstances() {
		activeInstances, err := s.tool.GetKvmInstances()
		if err != nil {
			s.lg.Error("get active instances failed", slogx.Error(err))
		}
		targets.Instances = activeInstances
	}
	if s.hostVeth {
		targets.Containers = s.resolveContainers(resp, s.syncTargets.Containers)
	}
	return targets
}

// fuseAllowsStrategy hands the fuse fields of a changed strategy to the fuse and reports whether the strategy may be
// applied.
func (s *Syncer) fuseAllowsStrategy(ctx context.Context, resp *SyncStrategyResponse) bool {
	before, snap := s.fuse.State(), s.fuse.Snapshot()
	apply := s.fuse.OnStrategy(resp.MemFuseEnabled, resp.MemFused)
	after := s.fuse.State()
	switch {
	case !apply && (before == memfuse.Tripped || before == memfuse.Fused):
		s.fuseLg.Warn(
			"strategy ignored, memory fuse active",
			slog.String("state", after.String()),
			slog.Int("version", int(resp.Version)),
		)
	case !apply:
		s.fuseLg.Warn("memory fused per cpm, worker not started")
		if alive, _ := s.workerMgr.IsAlive(ctx); alive {
			if err := s.workerMgr.Kill(); err != nil {
				s.lg.Error("kill worker failed", slogx.Error(err))
			}
		}
	case before == memfuse.Fused:
		var attrs []any
		if snap != nil {
			attrs = append(attrs, slog.Int64("fused_at", snap.FusedAt.Unix()))
		}
		s.fuseLg.Info("memory fuse cleared by cpm", attrs...)
	case before == memfuse.Disabled && after == memfuse.Armed:
		s.fuseLg.Info(
			"memory fuse enabled",
			slog.Uint64("min_available_mb", s.cfg.MemFuse.MinAvailableMb),
			slog.Duration("check_interval", s.cfg.MemFuse.CheckInterval),
			slog.Int("fail_threshold", s.cfg.MemFuse.FailThreshold),
		)
	case before == memfuse.Armed && after == memfuse.Disabled:
		s.fuseLg.Info("memory fuse disabled")
	}
	return apply
}

// fuseReading measures memory for the strategy resp would run.
func (s *Syncer) fuseReading(ctx context.Context, resp *SyncStrategyResponse, activeInstances []string) (memfuse.Reading, error) {
	avail, err := s.memReader.Available(ctx)
	if err != nil {
		return memfuse.Reading{}, err
	}
	// An unsizable strategy fails in the worker manager on its own; the reserve still applies.
	nicCfg, _ := s.workerMgr.NicBufferTotalMb(resp, activeInstances)
	r := memfuse.Reading{
		MemAvailableMb: avail,
		NicBufferCfgMb: nicCfg,
		MemLimitMb:     resp.EffectiveMemLimitMb(s.defaultMemLimitMb),
	}
	if alive, _ := s.workerMgr.IsAlive(ctx); alive {
		// For the report only; a failed read leaves 0.
		r.WorkerRssMb, _ = s.memReader.ProcessRSS(ctx, s.workerMgr.Pid())
	}
	return r, nil
}

// startGate is the startup check. The worker manager asks it right before it allocates a capture ring, under its
// lock, so it only decides: the caller handles a refusal with refusedByFuse. It refuses while tripped or fused, and
// when the check trips the fuse. Only an armed fuse reads memory.
func (s *Syncer) startGate(ctx context.Context, alloc RingAlloc) bool {
	switch s.fuse.State() {
	case memfuse.Disabled:
		return true
	case memfuse.Tripped, memfuse.Fused:
		return false
	}
	avail, err := s.memReader.Available(ctx)
	if err != nil {
		s.fuseLg.Error("startup check skipped, read mem failed", slogx.Error(err))
		return true
	}
	r := memfuse.Reading{
		MemAvailableMb:    avail,
		NicBufferCfgMb:    alloc.TotalCfgMb,
		NewNicBufferCfgMb: alloc.NewCfgMb,
		MemLimitMb:        alloc.MemLimitMb,
	}
	if alloc.Pid != 0 {
		// For the report only; a failed read leaves 0.
		r.WorkerRssMb, _ = s.memReader.ProcessRSS(ctx, alloc.Pid)
	}
	if s.fuse.BeforeStart(r) {
		return true
	}

	attrs := []any{
		slog.String("reason", string(memfuse.ReasonStartup)),
		slog.Uint64("mem_available_mb", r.MemAvailableMb),
		slog.Uint64("new_nic_buffer_mb", r.NewNicBufferMb()),
		slog.Uint64("min_available_mb", s.cfg.MemFuse.MinAvailableMb),
		slog.Uint64("nic_buffer_mb", r.NicBufferMb()),
		slog.Uint64("nic_buffer_cfg_mb", r.NicBufferCfgMb),
		slog.Uint64("mem_limit_mb", r.MemLimitMb),
		slog.Uint64("worker_rss_mb", r.WorkerRssMb),
	}
	if alloc.Pid != 0 {
		attrs = append(attrs, slog.Int("worker_pid", alloc.Pid))
	}
	s.fuseLg.Error("startup check failed, memory fuse tripped", attrs...)
	return false
}

// refusedByFuse reports whether err is the start gate's refusal and, if so, finishes the trip: the worker is stopped
// if it was running and the fuse is reported at once.
func (s *Syncer) refusedByFuse(ctx context.Context, err error) bool {
	if !errors.Is(err, ErrStartRefused) {
		return false
	}
	s.trip(ctx)
	return true
}

// onFuseTick is one runtime check.
func (s *Syncer) onFuseTick(ctx context.Context) {
	if s.fuse.State() != memfuse.Armed || s.syncResp == nil {
		return
	}
	if alive, _ := s.workerMgr.IsAlive(ctx); !alive {
		return
	}
	r, err := s.fuseReading(ctx, s.syncResp, s.syncTargets.Instances)
	if err != nil {
		s.fuseLg.Error("read mem available failed", slogx.Error(err))
		return
	}

	c := s.fuse.OnCheck(r)
	switch {
	case c.Tripped:
		s.fuseLg.Error(
			"runtime check failed, memory fuse tripped",
			slog.String("reason", string(memfuse.ReasonRuntime)),
			slog.Int("hits", c.Hits),
			slog.Int("fail_threshold", s.cfg.MemFuse.FailThreshold),
			slog.Uint64("mem_available_mb", r.MemAvailableMb),
			slog.Uint64("min_available_mb", s.cfg.MemFuse.MinAvailableMb),
			slog.Uint64("worker_rss_mb", r.WorkerRssMb),
			slog.Uint64("mem_limit_mb", r.MemLimitMb),
			slog.Uint64("nic_buffer_mb", r.NicBufferMb()),
			slog.Int("worker_pid", s.workerMgr.Pid()),
		)
		s.trip(ctx)
	case c.Hits > 0:
		s.fuseLg.Warn(
			"runtime check failed",
			slog.Int("hits", c.Hits),
			slog.Int("fail_threshold", s.cfg.MemFuse.FailThreshold),
			slog.Uint64("mem_available_mb", r.MemAvailableMb),
			slog.Uint64("min_available_mb", s.cfg.MemFuse.MinAvailableMb),
			slog.Uint64("worker_rss_mb", r.WorkerRssMb),
		)
	case c.HitsBefore > 0:
		s.fuseLg.Info(
			"runtime check recovered",
			slog.Int("hits_before", c.HitsBefore),
			slog.Uint64("mem_available_mb", r.MemAvailableMb),
			slog.Uint64("min_available_mb", s.cfg.MemFuse.MinAvailableMb),
		)
	}
}

// trip kills the worker of a fuse that just tripped and reports at once. The fuse is already tripped, so no path
// starts the worker again while Kill blocks.
func (s *Syncer) trip(ctx context.Context) {
	if err := s.workerMgr.Kill(); err != nil {
		s.lg.Error("kill worker failed", slogx.Error(err))
	}
	s.syncMetric(ctx)
}

func (s *Syncer) memFuseEntry() *MemFuseEntry {
	state, snap := s.fuse.Report()
	e := &MemFuseEntry{State: state.String(), MinAvailableMb: s.cfg.MemFuse.MinAvailableMb}
	if snap == nil {
		if s.syncResp != nil {
			nicCfg, _ := s.workerMgr.NicBufferTotalMb(s.syncResp, s.syncTargets.Instances)
			e.NicBufferMb = memfuse.NicBufferMb(nicCfg)
		}
		return e
	}
	e.Reason = lo.ToPtr(string(snap.Reason))
	e.FusedTimestamp = lo.ToPtr(snap.FusedAt.Unix())
	e.NicBufferMb = snap.NicBufferMb()
	e.MemLimitMb = lo.ToPtr(snap.MemLimitMb)
	e.MemAvailableMb = lo.ToPtr(snap.MemAvailableMb)
	e.WorkerRssMb = lo.ToPtr(snap.WorkerRssMb)
	return e
}

func (s *Syncer) updateTaskStats(pid int, stats cpworker.StatsSummary) {
	s.lastStats[0] = s.lastStats[1]
	s.lastStats[1] = StatsWithPid{
		pid:   pid,
		stats: stats,
	}
}

func (s *Syncer) logTaskStats() {
	if s.lastStats[1].pid == 0 || (s.lastStats[0].pid != s.lastStats[1].pid) {
		return
	}

	formatPacketsStatsDiff := func(diff cpworker.PacketsStats, isLess bool) string {
		if isLess {
			return "-"
		}
		return formatPacketsStats(diff)
	}

	var attrs []any
	{
		t0 := time.Unix(s.lastStats[0].stats.Time.Sec, 0)
		t1 := time.Unix(s.lastStats[1].stats.Time.Sec, 0)
		attrs = append(attrs, slog.Duration("dur", t1.Sub(t0)))
	}
	cap0 := s.lastStats[0].stats.Capture
	cap1 := s.lastStats[1].stats.Capture
	out0 := s.lastStats[0].stats.Output
	out1 := s.lastStats[1].stats.Output
	pb1 := s.lastStats[1].stats.PipelineBuffer

	attrs = append(attrs, slog.String("cap_pkts", formatPacketsStatsDiff(cap1.CapPackets.Sub(cap0.CapPackets))))
	attrs = append(attrs, slog.String("drop_pkts", formatPacketsStatsDiff(cap1.DropPackets.Sub(cap0.DropPackets))))
	attrs = append(attrs, slog.String("ifdrop_pkts", formatPacketsStatsDiff(cap1.IfdropPackets.Sub(cap0.IfdropPackets))))
	attrs = append(attrs, slog.String("fwd_pkts", formatPacketsStatsDiff(out1.FwdPackets.Sub(out0.FwdPackets))))
	attrs = append(attrs, slog.String("dir_drop_pkts", formatPacketsStatsDiff(out1.DirectionDropPackets.Sub(out0.DirectionDropPackets))))
	attrs = append(attrs, slog.String("err_drop_pkts", formatPacketsStatsDiff(out1.ErrorDropPackets.Sub(out0.ErrorDropPackets))))
	attrs = append(attrs, slog.String("limit_drop_pkts", formatPacketsStatsDiff(out1.RatelimitDropPackets.Sub(out0.RatelimitDropPackets))))
	attrs = append(attrs, slog.String("heartbeat_pkts", formatPacketsStatsDiff(out1.HeartbeatPackets.Sub(out0.HeartbeatPackets))))
	attrs = append(attrs, slog.Uint64("pipeline_buffer_mem_total", pb1.MemTotal))
	attrs = append(attrs, slog.Uint64("pipeline_buffer_mem_used", pb1.MemUsed))
	attrs = append(attrs, slog.Uint64("pipeline_buffer_ring_total", pb1.RingTotal))
	attrs = append(attrs, slog.Uint64("pipeline_buffer_ring_used", pb1.RingUsed))

	s.lg.Info("stats", attrs...)
}

func (s *Syncer) syncMetric(ctx context.Context) {
	if s.regResp == nil {
		s.updateTaskStats(0, cpworker.StatsSummary{})
		return
	}

	var durStats struct {
		worker time.Duration
		system time.Duration
		sync   time.Duration
	}

	var req SyncMetricsRequest

	begin := time.Now()
	isAlive, err := s.workerMgr.IsAlive(ctx)
	if err != nil {
		s.lg.Error("check worker alive failed", slogx.Error(err))
	}
	if isAlive {
		pid := s.workerMgr.Pid()
		metrics := MetricsEntry{
			SamplingTimestamp:      time.Now().Unix(),
			SamplingMicroTimestamp: time.Now().UnixMicro() % 1e6,
			CapBuff:                s.bufferSizePerTask,
			StartTime:              s.workerMgr.StartTime().Unix(),
		}
		workerBegin := time.Now()
		stats, err := s.workerMgr.CollectStatsSummary(ctx)
		if err != nil {
			s.lg.Error("collect cpworker stats error", slogx.Error(err))
		} else {
			s.updateTaskStats(pid, stats)
			metrics.SetTaskStats(stats)
		}
		durStats.worker = time.Since(workerBegin)

		systemBegin := time.Now()
		if err := s.collectSysStats(ctx, int32(pid), &metrics); err != nil {
			s.lg.Error("collect system metrics failed", slogx.Error(err))
		}
		durStats.system = time.Since(systemBegin)

		req.Metrics = &metrics

		// 不上报 pid 表示: 未捕获状态
		req.Pid = lo.ToPtr(int32(pid))
	} else {
		s.updateTaskStats(0, cpworker.StatsSummary{})
	}

	logs := s.logBuf.Clear()
	if logs == nil {
		logs = []LogEntry{}
	}
	req.Logs = logs
	req.MemFuse = s.memFuseEntry()

	syncBegin := time.Now()
	err = s.client.SyncMetrics(ctx, s.regResp.Id, req)
	switch {
	case err != nil:
		s.lg.Error("send metrics to cpm error", slogx.Error(err))
	case s.fuse.OnReportAck():
		s.fuseLg.Info(
			"memory fuse reported to cpm",
			slog.String("state", memfuse.Fused.String()),
			slog.Int64("fused_at", s.fuse.Snapshot().FusedAt.Unix()),
		)
	}
	durStats.sync = time.Since(syncBegin)

	s.lg.Info(
		"sync metrics finished",
		slog.String("total_dur", time.Since(begin).String()),
		slog.String("worker_dur", durStats.worker.String()),
		slog.String("system_dur", durStats.system.String()),
		slog.String("sync_dur", durStats.sync.String()),
		slog.Int("log_count", len(req.Logs)),
		slog.String("mem_fuse_state", s.fuse.State().String()),
	)
}

func (s *Syncer) collectSysStats(ctx context.Context, pid int32, metrics *MetricsEntry) error {
	p, err := process.NewProcess(pid)
	if err != nil {
		return errors.Wrapf(err, "new process")
	}

	cpuPercent, err := p.CPUPercentWithContext(ctx)
	if err != nil {
		return errors.Wrapf(err, "get cpu percent")
	}
	cpuCnt, err := cpu.Counts(true)
	if err != nil {
		return errors.Wrapf(err, "get cpu count")
	}
	metrics.CpuLoad = cpuPercent / 100
	metrics.CpuLoadRate = metrics.CpuLoad / float64(cpuCnt)

	processMemory, err := p.MemoryInfoWithContext(ctx)
	if err != nil {
		return errors.Wrapf(err, "get process memory")
	}

	machineMemory, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return errors.Wrapf(err, "get machine memory")
	}

	metrics.MemUse = processMemory.RSS
	metrics.MemUseRate = float64(metrics.MemUse) / float64(machineMemory.Total)

	return nil
}

func formatPacketsStats(s cpworker.PacketsStats) string {
	v := fmt.Sprintf("%d", s.Packets)
	if s.Peta != 0 {
		v = fmt.Sprintf("%d Peta, %s", s.Peta, v)
	}
	return v
}

func networkInterfaces() ([]NicEntry, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, errors.Wrap(err, "get network interfaces")
	}

	result := make([]NicEntry, 0, len(ifs))
	for _, intf := range ifs {
		nic := NicEntry{
			Index:         intf.Index,
			Name:          intf.Name,
			Mac:           intf.HardwareAddr.String(),
			Flags:         int(intf.Flags),
			Mtu:           intf.MTU,
			InetAddresses: []string{}, // 不能为nil，可以为空数组
		}

		addrs, err := intf.Addrs()
		if err != nil {
			return nil, errors.Wrapf(err, "get interface %q addresses", intf.Name)
		}

		for _, addr := range addrs {
			nic.InetAddresses = append(nic.InetAddresses, addr.String())
		}
		result = append(result, nic)
	}
	return result, nil
}
