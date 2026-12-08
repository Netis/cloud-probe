package cpm

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pkg/errors"
	"github.com/samber/lo"
	flag "github.com/spf13/pflag"

	"github.com/Netis/cloud-probe/cpdaemon/pkg/common"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/tool"
	"github.com/Netis/cloud-probe/cpdaemon/pkg/worker"
)

type workerTaskBuilder struct {
	tool       Tool
	daemonUUID string
	targets    NodeTargets
	// hostVeth captures containers on their host veth (container_capture_mode host_veth) instead of entering their netns.
	hostVeth bool
	buffSize uint64

	warnings []error
	tasks    []builtTask
}

type builtTask struct {
	cfg *worker.TaskConfig
	// fpExtra takes part in the fingerprint only and is not sent to cpworker.
	fpExtra map[string]string
}

func (b *workerTaskBuilder) addStrategy(strategy StrategyEntry) {
	// check strategy is valid
	_, err := b.newTaskConfig(strategy, taskItem{
		nicName: "eth0",
		obsIdx:  0,
		typ:     TaskTypeInterface,
	})
	if err != nil {
		b.warnings = append(b.warnings, err)
		return
	}

	switch {
	case len(strategy.ContainerIds) > 0:
		b.addContainerIds(strategy)
	case len(strategy.InterfaceNames) > 0:
		for i, interfaceName := range strategy.InterfaceNames {
			b.addInterfaceName(strategy, interfaceName, i)
		}
	case len(strategy.InstanceNames) > 0:
		for i, instanceName := range strategy.InstanceNames {
			b.addInstanceName(strategy, instanceName, i)
		}
	}
}

func (b *workerTaskBuilder) addContainerIds(strategy StrategyEntry) {
	if b.hostVeth {
		b.addHostVethContainers(strategy)
		return
	}
	var idx int
	for _, cId := range strategy.ContainerIds {
		containerId, nics := decodeContainerId(cId)
		if containerId == "" {
			b.warnings = append(b.warnings, errors.Errorf("invalid container id: %s", cId))
			continue
		}

		hostPid, err := b.tool.GetContainerHostPid(containerId)
		if err != nil {
			b.warnings = append(b.warnings, errors.Wrapf(err, "get container(%s) host process id failed", containerId))
			idx += len(nics)
			continue
		}

		for _, nic := range nics {
			b.addContainerId(strategy, hostPid, nic, idx)
			idx++
		}
	}
}

func (b *workerTaskBuilder) addContainerId(strategy StrategyEntry, hostPid int, nic string, obsIdx int) {
	item := taskItem{
		typ:         TaskTypeContainer,
		nicName:     nic,
		netns:       fmt.Sprintf("/proc/%d/ns/net", hostPid),
		obsIdx:      obsIdx,
		dumpSubDirs: []string{strconv.Itoa(hostPid), nic},
	}

	task, err := b.newTaskConfig(strategy, item)
	if err != nil {
		b.warnings = append(b.warnings, err)
		return
	}
	b.tasks = append(b.tasks, builtTask{cfg: task})
}

// addHostVethContainers adds a task per container interface on its host veth, resolved by the syncer. A host veth
// is captured once per strategy: several containers of a Pod, or the old and new id of a restarted container,
// resolve to the same veth. Every container interface keeps its observation index whether or not it gets a task.
func (b *workerTaskBuilder) addHostVethContainers(strategy StrategyEntry) {
	var idx int
	captured := map[int]bool{}
	for _, cId := range strategy.ContainerIds {
		containerId, nics := decodeContainerId(cId)
		if containerId == "" {
			b.warnings = append(b.warnings, errors.Errorf("invalid container id: %s", cId))
			continue
		}
		if !tool.IsContainerId(containerId) {
			b.warnings = append(b.warnings, errors.Errorf("invalid container id: %s, want 12 to 64 hex digits", cId))
			idx += len(nics)
			continue
		}
		for _, nic := range nics {
			obsIdx := idx
			idx++
			target, ok := b.targets.Containers[tool.ContainerNic{ContainerId: containerId, Nic: nic}]
			if !ok {
				b.warnings = append(b.warnings, errors.Errorf("container %s interface %s: host veth not resolved", containerId, nic))
				continue
			}
			if captured[target.Ifindex] {
				continue
			}
			if b.addHostVethTask(strategy, containerId, nic, target, obsIdx) {
				captured[target.Ifindex] = true
			}
		}
	}
}

func (b *workerTaskBuilder) addHostVethTask(
	strategy StrategyEntry,
	containerId, nic string,
	target tool.ContainerTarget,
	obsIdx int,
) bool {
	item := taskItem{
		typ:         TaskTypeContainer,
		nicName:     target.Name,
		obsIdx:      obsIdx,
		dumpSubDirs: []string{containerId, nic},
		pod:         &podInterface{nic: nic, addrs: target.PodAddrs},
	}
	task, err := b.newTaskConfig(strategy, item)
	if err != nil {
		b.warnings = append(b.warnings, errors.WithMessagef(err, "container %s interface %s", containerId, nic))
		return false
	}
	// A veth recreated under the same name is a new interface; the old capture handle is dead. The ifindex makes
	// cpworker replace the task instead of keeping it.
	b.tasks = append(b.tasks, builtTask{
		cfg:     task,
		fpExtra: map[string]string{"host_ifindex": strconv.Itoa(target.Ifindex)},
	})
	return true
}

func (b *workerTaskBuilder) addInterfaceName(strategy StrategyEntry, interfaceName string, obsIdx int) {
	item := taskItem{
		typ:         TaskTypeInterface,
		nicName:     interfaceName,
		obsIdx:      obsIdx,
		dumpSubDirs: []string{interfaceName},
	}

	task, err := b.newTaskConfig(strategy, item)
	if err != nil {
		b.warnings = append(b.warnings, err)
		return
	}

	b.tasks = append(b.tasks, builtTask{cfg: task})
}

func (b *workerTaskBuilder) addInstanceName(strategy StrategyEntry, instanceName string, obsIdx int) {
	if !slices.Contains(b.targets.Instances, instanceName) {
		b.warnings = append(b.warnings, errors.Errorf("instance name not found: %s", instanceName))
		return
	}

	ifs, err := b.tool.GetKvmInstanceNics(instanceName)
	if err != nil {
		b.warnings = append(b.warnings, err)
		return
	}
	if len(ifs) == 0 {
		b.warnings = append(b.warnings, errors.Errorf("instance %s has no interfaces", instanceName))
		return
	}

	item := taskItem{
		typ:         TaskTypeKvmInstance,
		nicName:     ifs[0],
		obsIdx:      obsIdx,
		dumpSubDirs: []string{ifs[0]},
	}
	task, err := b.newTaskConfig(strategy, item)
	if err != nil {
		b.warnings = append(b.warnings, err)
		return
	}

	b.tasks = append(b.tasks, builtTask{cfg: task})
}

func (b *workerTaskBuilder) newTaskConfig(strategy StrategyEntry, item taskItem) (*worker.TaskConfig, error) {
	task := worker.TaskConfig{
		Capturer: worker.CapturerConfig{
			Type: worker.CapturerType_Libpcap,
			Libpcap: &worker.LibpcapConfig{
				BufferSizeMB: lo.ToPtr(b.buffSize),
			},
		},
	}

	if strategy.Bpf != nil {
		task.Capturer.Libpcap.Bpf = strategy.Bpf
	}

	startupArgs := &startupArgs{}
	if strategy.Startup != nil {
		var err error
		startupArgs, err = parseStartup(*strategy.Startup, true)
		if err != nil {
			return nil, errors.Wrapf(err, "parse startup failed: %s", *strategy.Startup)
		}
	}
	if err := validateStrategy(strategy, startupArgs); err != nil {
		return nil, err
	}

	if startupArgs.Snaplen != nil {
		task.Capturer.Libpcap.Snaplen = lo.ToPtr(*startupArgs.Snaplen)
	}
	if startupArgs.Timeout != nil {
		task.Capturer.Libpcap.TimeoutMs = lo.ToPtr(int(*startupArgs.Timeout))
	}
	if isTrue(startupArgs.NoFilter) {
		allowNoFilter := func() bool {
			if item.typ != TaskTypeInterface {
				return true
			}
			if !slices.Contains([]string{PacketChannelType_GRE, PacketChannelType_VXLAN}, strategy.PacketChannelType) {
				return false
			}
			if startupArgs.BindDevice == nil {
				return false
			}
			if *startupArgs.BindDevice == item.nicName {
				return false
			}
			return true
		}()
		if !allowNoFilter {
			return nil, errors.Errorf("nofilter only allowed when bind_device is set and different from the snoop interface")
		}
	}
	task.Capturer.Libpcap.NotFilterOutputHosts = startupArgs.NoFilter

	if strategy.ReqPatternType != nil {
		switch *strategy.ReqPatternType {
		case ReqPatternType_AUTO:
			task.ReqPattern = &worker.ReqPatternConfig{
				Type: worker.ReqPatternType_AUTO,
			}
		case ReqPatternType_CUSTOM:
			task.ReqPattern = &worker.ReqPatternConfig{
				Type:   worker.ReqPatternType_CUSTOM,
				Custom: &worker.CustomReqPatternConfig{},
			}
			if strategy.ReqPattern != nil {
				task.ReqPattern.Custom.Pattern = *strategy.ReqPattern
			}
		}
	}

	output := worker.OutputConfig{}
	if strategy.SliceLen != nil && *strategy.SliceLen > 0 {
		output.Slice = lo.ToPtr(uint64(*strategy.SliceLen))
	}

	if strategy.ForwardRateLimit != nil && *strategy.ForwardRateLimit > 0 {
		output.RateLimitMbps = lo.ToPtr(uint64(*strategy.ForwardRateLimit))
	}

	switch strategy.PacketChannelType {
	case PacketChannelType_VXLAN:
		output.Type = worker.OutputType_Vxlan
		output.Vxlan = &worker.VxlanOutputConfig{
			Host: strategy.Address,
		}
		if strategy.Port != nil {
			output.Vxlan.Port = strategy.Port
		}

		if strategy.CapTime != nil {
			if *strategy.CapTime == 1 {
				output.Vxlan.CaptureTime = lo.ToPtr(true)
			} else {
				output.Vxlan.CaptureTime = lo.ToPtr(false)
			}
		}
		output.Vxlan.BindDevice = startupArgs.BindDevice
		output.Vxlan.Pmtudisc = startupArgs.Pmtudisc
		if strategy.HasPacketSplit {
			output.Vxlan.Split = &worker.PacketSplitConfig{
				MaxPayloadSize: strategy.PacketSplitBytes,
			}
			if strategy.RecalculateChecksum {
				output.Vxlan.Split.RecalculateChecksum = lo.ToPtr(strategy.RecalculateChecksum)
			}
		}

		if usesVni1(strategy) {
			if strategy.HasServiceTag && strategy.ServiceTag != nil {
				output.Vxlan.Vni1 = lo.ToPtr(uint32(*strategy.ServiceTag))
			} else {
				output.Vxlan.Vni1 = lo.ToPtr(uint32(0xffffff))
			}
		} else {
			var tag Vni2Tag
			tag.ResourcePointDirection = 0
			if strategy.HasObservationTag {
				if len(strategy.ObservationDomainIds) > item.obsIdx {
					tag.ObservationDomainId = strategy.ObservationDomainIds[item.obsIdx]
				} else {
					tag.ObservationDomainId = 1
				}
				if len(strategy.ObservationPointIds) > item.obsIdx {
					tag.ObservationPointId = uint32(strategy.ObservationPointIds[item.obsIdx])
				} else {
					tag.ObservationPointId = 1
				}
			} else {
				tag.ObservationDomainId = 1
				tag.ObservationPointId = 1
			}
			if strategy.HasExtensionFlag && strategy.ExtensionFlag != nil {
				tag.ExtensionFlag = uint32(*strategy.ExtensionFlag)
			} else {
				tag.ExtensionFlag = 0
			}
			output.Vxlan.Vni2 = lo.ToPtr(tag.Encode())
		}

	case PacketChannelType_GRE:
		output.Type = worker.OutputType_Gre
		output.Gre = &worker.GreOutputConfig{
			Host: strategy.Address,
		}
		if strategy.HasServiceTag && strategy.ServiceTag != nil {
			output.Gre.ServiceTag = lo.ToPtr(uint32(*strategy.ServiceTag))
		}
		output.Gre.BindDevice = startupArgs.BindDevice
		output.Gre.Pmtudisc = startupArgs.Pmtudisc
	case PacketChannelType_ZMQ:
		output.Type = worker.OutputType_Zmq
		output.Zmq = &worker.ZmqOutputConfig{
			Host: strategy.Address,
			Uuid: b.daemonUUID,
		}
		output.Zmq.Port = *strategy.Port // validateStrategy requires it
		if strategy.HasServiceTag && strategy.ServiceTag != nil {
			output.Zmq.ServiceTag = lo.ToPtr(uint32(*strategy.ServiceTag))
		}
		output.Zmq.Hwm = startupArgs.ZmqHwm
		if strategy.ZmqHeartbeatMs != nil {
			output.Zmq.HeartbeatMs = strategy.ZmqHeartbeatMs
		}
	case PacketChannelType_FILE:
		output.Type = worker.OutputType_RotatingFile
		if strategy.DumpDir == nil {
			return nil, errors.New("missing dumpDir")
		}

		dirParts := append([]string{*strategy.DumpDir}, item.dumpSubDirs...)
		fileRoot := filepath.Join(dirParts...)
		if err := os.MkdirAll(fileRoot, 0o755); err != nil {
			return nil, errors.Wrapf(err, "create dump dir failed: %s", fileRoot)
		}
		output.RotatingFile = &worker.RotatingFileOutputConfig{
			FileRoot: fileRoot,
		}
		if strategy.DumpInterval != nil {
			output.RotatingFile.MaxFileInterval = lo.ToPtr(int32(*strategy.DumpInterval))
		}
	default:
		return nil, errors.Errorf("packet channel type not supported: %s", strategy.PacketChannelType)
	}

	task.Outputs = append(task.Outputs, output)
	task.Capturer.Libpcap.Interface = item.nicName
	if item.netns != "" {
		task.Capturer.Libpcap.Netns = lo.ToPtr(item.netns)
	}
	if item.pod != nil {
		if err := rewriteForHostVeth(&task, *item.pod); err != nil {
			return nil, err
		}
	}
	return &task, nil
}

// rewriteForHostVeth adapts what cpworker derives from the capture interface. On the host veth, "auto" would judge
// direction by the veth's MAC, which is not the Pod's, and nic.<if> would resolve in the host netns. Both are given
// the Pod interface's addresses instead; a task that has neither needs no address.
func rewriteForHostVeth(task *worker.TaskConfig, pod podInterface) error {
	if rp := task.ReqPattern; rp != nil {
		switch rp.Type {
		case worker.ReqPatternType_AUTO:
			if len(pod.addrs) == 0 {
				return errors.Errorf("pod interface %s has no address, cannot rewrite the auto direction rule", pod.nic)
			}
			// Non-IP frames, which auto gave a direction by MAC, get none.
			task.ReqPattern = &worker.ReqPatternConfig{
				Type:   worker.ReqPatternType_CUSTOM,
				Custom: &worker.CustomReqPatternConfig{Pattern: podHostPattern(pod.addrs)},
			}
		case worker.ReqPatternType_CUSTOM:
			pattern, err := replaceNicMacros(rp.Custom.Pattern, pod)
			if err != nil {
				return errors.WithMessage(err, "reqPattern")
			}
			rp.Custom.Pattern = pattern
		}
	}
	if bpf := task.Capturer.Libpcap.Bpf; bpf != nil {
		replaced, err := replaceNicMacros(*bpf, pod)
		if err != nil {
			return errors.WithMessage(err, "bpf")
		}
		task.Capturer.Libpcap.Bpf = lo.ToPtr(replaced)
	}
	return nil
}

// podHostPattern matches every address of the Pod interface. Matching only the first would miss the Pod IP when
// another address sorts before it, such as a VIP on the Pod's lo, which a /32 CNI leaves no way to tell from it.
func podHostPattern(addrs []netip.Addr) string {
	hosts := make([]string, len(addrs))
	for i, a := range addrs {
		hosts[i] = "host " + a.String()
	}
	return strings.Join(hosts, " or ")
}

// replaceNicMacros replaces the nic.<if> tokens of a bpf or req pattern with the Pod interface's first address,
// IPv4 first, as cpworker does with the interfaces of its netns (bpf_util.c: a token starts at the beginning or
// after whitespace or a parenthesis and ends at one). Only the captured Pod interface is known here, so a token
// naming another interface is an error rather than a filter on the wrong address.
func replaceNicMacros(s string, pod podInterface) (string, error) {
	const prefix = "nic."
	isDelim := func(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '(' || c == ')' }
	var out strings.Builder
	for i := 0; i < len(s); {
		if !strings.HasPrefix(s[i:], prefix) || (i > 0 && !isDelim(s[i-1])) {
			out.WriteByte(s[i])
			i++
			continue
		}
		end := i + len(prefix)
		for end < len(s) && !isDelim(s[end]) {
			end++
		}
		name := s[i+len(prefix) : end]
		if name != pod.nic {
			return "", errors.Errorf("%s%s: only nic.%s, the captured pod interface, is supported in host_veth mode",
				prefix, name, pod.nic)
		}
		if len(pod.addrs) == 0 {
			return "", errors.Errorf("%s%s: pod interface has no address", prefix, name)
		}
		out.WriteString(pod.addrs[0].String())
		i = end
	}
	return out.String(), nil
}

// Limits that cpworker enforces on the values below (cpworker/src/config.c).
const (
	maxPort             = 65535
	maxPacketSplitBytes = 65535 // vxlan.split.max_payload_size is a uint16
	maxZmqHeartbeatMs   = 60000
)

var pmtudiscOptions = []string{"do", "dont", "want"}

// validateStrategy rejects the values that cpworker would reject (cpworker/src/config.c and output
// creation). cpworker refuses the whole config when a single task is invalid, so an invalid value
// must drop only its own strategy here instead of failing every reload.
func validateStrategy(strategy StrategyEntry, args *startupArgs) error {
	if args.Timeout != nil && *args.Timeout < 0 {
		return errors.Errorf("invalid startup --timeout %d: must be >= 0", *args.Timeout)
	}
	if strategy.ReqPatternType != nil && *strategy.ReqPatternType == ReqPatternType_CUSTOM &&
		(strategy.ReqPattern == nil || strings.TrimSpace(*strategy.ReqPattern) == "") {
		return errors.New("invalid reqPattern: a CUSTOM req pattern must not be empty")
	}

	checkServiceTag := func() error {
		if strategy.HasServiceTag && strategy.ServiceTag != nil && *strategy.ServiceTag < 0 {
			return errors.Errorf("invalid serviceTag %d: must be >= 0", *strategy.ServiceTag)
		}
		return nil
	}

	switch strategy.PacketChannelType {
	case PacketChannelType_VXLAN:
		if err := checkIPv4Address(strategy.Address); err != nil {
			return err
		}
		if strategy.Port != nil {
			if err := checkPort(*strategy.Port); err != nil {
				return err
			}
		}
		if err := checkPmtudisc(args.Pmtudisc); err != nil {
			return err
		}
		if strategy.HasPacketSplit && strategy.PacketSplitBytes != nil &&
			(*strategy.PacketSplitBytes < 0 || *strategy.PacketSplitBytes > maxPacketSplitBytes) {
			return errors.Errorf("invalid packetSplitBytes %d: must be between 0 and %d", *strategy.PacketSplitBytes,
				maxPacketSplitBytes)
		}
		if usesVni1(strategy) {
			return checkServiceTag()
		}
	case PacketChannelType_GRE:
		if err := checkIPv4Address(strategy.Address); err != nil {
			return err
		}
		if err := checkPmtudisc(args.Pmtudisc); err != nil {
			return err
		}
		return checkServiceTag()
	case PacketChannelType_ZMQ:
		// libzmq resolves host names, so any non-empty address can be connected to.
		if strategy.Address == "" {
			return errors.New("invalid address: must not be empty")
		}
		if strategy.Port == nil {
			return errors.New("missing zmq.port")
		}
		if err := checkPort(*strategy.Port); err != nil {
			return err
		}
		if args.ZmqHwm != nil && *args.ZmqHwm < 0 {
			return errors.Errorf("invalid startup --zmq_hwm %d: must be >= 0", *args.ZmqHwm)
		}
		if strategy.ZmqHeartbeatMs != nil && (*strategy.ZmqHeartbeatMs < 0 || *strategy.ZmqHeartbeatMs > maxZmqHeartbeatMs) {
			return errors.Errorf("invalid zmqHeartbeatMs %d: must be between 0 and %d", *strategy.ZmqHeartbeatMs,
				maxZmqHeartbeatMs)
		}
		return checkServiceTag()
	case PacketChannelType_FILE:
		if strategy.DumpInterval != nil && *strategy.DumpInterval < 0 {
			return errors.Errorf("invalid dumpInterval %d: must be >= 0", *strategy.DumpInterval)
		}
	}
	return nil
}

// gre and vxlan outputs take the destination as an IPv4 literal (inet_pton(AF_INET)).
func checkIPv4Address(address string) error {
	addr, err := netip.ParseAddr(address)
	if err != nil || !addr.Is4() {
		return errors.Errorf("invalid address %q: must be an IPv4 address", address)
	}
	return nil
}

func checkPort(port int32) error {
	if port < 1 || port > maxPort {
		return errors.Errorf("invalid port %d: must be between 1 and %d", port, maxPort)
	}
	return nil
}

func checkPmtudisc(pmtudisc *string) error {
	if pmtudisc != nil && !slices.Contains(pmtudiscOptions, *pmtudisc) {
		return errors.Errorf("invalid startup --pmtudisc_option %q: must be one of %s", *pmtudisc,
			strings.Join(pmtudiscOptions, ", "))
	}
	return nil
}

func usesVni1(strategy StrategyEntry) bool {
	return strategy.ApiVersion == nil || *strategy.ApiVersion == "v1"
}

func (b *workerTaskBuilder) build() ([]*worker.TaskConfig, []error) {
	fingerprints := make(map[string]struct{})
	tasks := make([]*worker.TaskConfig, 0, len(b.tasks))
	for _, t := range b.tasks {
		task := t.cfg
		tasks = append(tasks, task)
		labels := task.FingerPrintLables()
		for k, v := range t.fpExtra {
			labels[k] = v
		}
		seq := 1
		for {
			fingerprint := common.LabelsToFingerprint(labels).UUID().String()
			_, exists := fingerprints[fingerprint]
			if !exists {
				fingerprints[fingerprint] = struct{}{}
				task.Fingerprint = lo.ToPtr(fingerprint)
				break
			}
			labels["_seq"] = fmt.Sprintf("%d", seq)
			seq++
		}
	}
	return tasks, b.warnings
}

func decodeContainerId(containerId string) (string, []string) {
	// 来源旧版本C++实现，支持多个连续的下划线
	parts := strings.FieldsFunc(containerId, func(r rune) bool {
		return r == '_'
	})
	if len(parts) == 0 {
		return "", nil
	}
	nics := parts[1:]
	if len(nics) == 0 {
		// 未指定nic，默认使用eth0
		nics = []string{"eth0"}
	}

	id := parts[0]
	i := strings.Index(id, "://")
	if i != -1 {
		// 处理类似 "docker://container_id" 的格式
		id = id[i+3:]
	}

	return id, nics
}

type TaskType int

const (
	TaskTypeInterface TaskType = iota + 1
	TaskTypeContainer
	TaskTypeKvmInstance
)

type taskItem struct {
	typ     TaskType
	nicName string
	netns   string
	// pod is the Pod interface behind a host veth task, nil otherwise.
	pod *podInterface

	obsIdx      int
	dumpSubDirs []string
}

type podInterface struct {
	nic   string
	addrs []netip.Addr // IPv4 first
}

/*
typedef struct {
    uint32_t resourcePointDirection:2;
    uint32_t observationPointId:5;
    uint32_t extensionFlag:1;
    uint32_t observationDomainId:24;
} Vni2Tag;

int main() {
	uint32_t service_tag;
	Vni2Tag tag;
	tag.observationDomainId = 3568;
    tag.extensionFlag = 0;
    tag.observationPointId = 9;
    tag.resourcePointDirection = 0;
	memcpy(&serviceTag, &tag, sizeof(serviceTag));
}
*/

type Vni2Tag struct {
	ResourcePointDirection uint32 // 2bits
	ObservationPointId     uint32 // 5bits
	ExtensionFlag          uint32 // 1bit
	ObservationDomainId    uint32 // 24bits
}

func (t Vni2Tag) Encode() uint32 {
	return (t.ResourcePointDirection & 0x03) |
		(t.ObservationPointId&0x1F)<<2 |
		(t.ExtensionFlag&0x01)<<7 |
		(t.ObservationDomainId&0x00FFFFFF)<<8
}

type startupArgs struct {
	Snaplen    *int
	Timeout    *int
	BindDevice *string
	Pmtudisc   *string
	ZmqHwm     *int
	NoFilter   *bool

	Priority    *bool // unused，非任务级别参数
	CpuAffinity *int  // unused，非任务级别参数
}

func parseStartup(startup string, ignoreUnknown bool) (*startupArgs, error) {
	args, err := splitArgs(startup)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	f := flag.NewFlagSet("", flag.ContinueOnError)
	snaplen := f.IntP("snaplen", "s", 0, "snaplen")
	timeout := f.IntP("timeout", "t", 0, "timeout")
	bindDevice := f.StringP("bind_device", "B", "", "bind device")
	pmtudisc := f.StringP("pmtudisc_option", "M", "", "select Path MTU Discovery option")
	zmqHwm := f.Int("zmq_hwm", 100, "ZMQ high watermark")
	noFilter := f.Bool("nofilter", false, "force no filter, you confirm that the snoop interface is different from the output interface")
	priority := f.BoolP("priority", "p", false, "set high priority mode")
	cpuAffinity := f.Int("cpu", -1, "set CPU affinity core")

	err = f.Parse(args)
	switch {
	case isUnknownFlagError(err):
		if !ignoreUnknown {
			return nil, errors.WithStack(err)
		}
	case err != nil:
		return nil, errors.WithStack(err)
	}

	res := &startupArgs{}
	if f.Changed("snaplen") {
		res.Snaplen = snaplen
	}
	if f.Changed("timeout") {
		res.Timeout = timeout
	}
	if f.Changed("bind_device") {
		res.BindDevice = bindDevice
	}
	if f.Changed("pmtudisc_option") {
		res.Pmtudisc = pmtudisc
	}
	if f.Changed("zmq_hwm") {
		res.ZmqHwm = zmqHwm
	}
	if f.Changed("nofilter") {
		res.NoFilter = noFilter
	}
	if f.Changed("priority") {
		res.Priority = priority
	}
	if f.Changed("cpu") {
		res.CpuAffinity = cpuAffinity
	}

	return res, nil
}

func isTrue(v *bool) bool {
	return v != nil && *v
}
