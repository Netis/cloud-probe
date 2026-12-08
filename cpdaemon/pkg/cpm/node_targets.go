package cpm

import (
	"fmt"
	"log/slog"
	"slices"

	"github.com/Netis/cloud-probe/cpdaemon/pkg/tool"
	"github.com/Netis/cloud-probe/cpgolib/slogx"
)

// NodeTargets is what the syncer found on the node for the strategy it applies.
type NodeTargets struct {
	// Instances are the running KVM instances.
	Instances []string
	// Containers are the host veths of the strategy's containers, in host_veth mode only.
	Containers map[tool.ContainerNic]tool.ContainerTarget
}

// containerNics returns the container interfaces the strategy captures, in order and without duplicates. Ids that
// are not container ids are left to the task builder to report.
func containerNics(resp *SyncStrategyResponse) []tool.ContainerNic {
	var res []tool.ContainerNic
	for _, strategy := range resp.Strategy {
		for _, cId := range strategy.ContainerIds {
			id, nics := decodeContainerId(cId)
			if !tool.IsContainerId(id) {
				continue
			}
			for _, nic := range nics {
				key := tool.ContainerNic{ContainerId: id, Nic: nic}
				if !slices.Contains(res, key) {
					res = append(res, key)
				}
			}
		}
	}
	return res
}

// sameCaptureTargets reports whether two resolutions give the same tasks: same host veths, same Pod addresses. A
// new pid or nsid behind the same veth (a restarted container) changes nothing.
func sameCaptureTargets(a, b map[tool.ContainerNic]tool.ContainerTarget) bool {
	if len(a) != len(b) {
		return false
	}
	for k, ta := range a {
		tb, ok := b[k]
		if !ok || ta.HostVeth != tb.HostVeth || !slices.Equal(ta.PodAddrs, tb.PodAddrs) {
			return false
		}
	}
	return true
}

// resolveContainers resolves the host veth of each container interface of resp. A container interface that fails
// this round keeps its previous veth while that veth, same name and ifindex, still exists: the veth lives as long
// as the Pod sandbox, so the Pod is still there, and capture goes on while its container restarts or has no
// process. A round that cannot run at all keeps every previous target.
func (s *Syncer) resolveContainers(resp *SyncStrategyResponse, prev map[tool.ContainerNic]tool.ContainerTarget) map[tool.ContainerNic]tool.ContainerTarget {
	reqs := containerNics(resp)
	if len(reqs) == 0 {
		return nil
	}

	res, err := s.tool.ResolveContainerTargets(reqs)
	if err != nil {
		s.logResolveRound(err)
		kept := map[tool.ContainerNic]tool.ContainerTarget{}
		for _, req := range reqs {
			if t, ok := prev[req]; ok {
				kept[req] = t
			}
		}
		return kept
	}
	s.logResolveRound(nil)

	targets := map[tool.ContainerNic]tool.ContainerTarget{}
	for _, req := range reqs {
		if t, ok := res.Targets[req]; ok {
			targets[req] = t
			s.logResolve(req, "resolved", t, nil)
			continue
		}
		rerr := res.Errors[req]
		if t, ok := prev[req]; ok && slices.Contains(res.HostVeths, t.HostVeth) {
			targets[req] = t
			s.logResolve(req, "kept, host veth still present", t, rerr)
			continue
		}
		s.logResolve(req, "failed", tool.ContainerTarget{}, rerr)
	}
	for req := range s.resolveLog {
		if !slices.Contains(reqs, req) {
			delete(s.resolveLog, req)
		}
	}
	return targets
}

// logResolve logs a container interface's resolution when it differs from the last one logged.
func (s *Syncer) logResolve(req tool.ContainerNic, outcome string, t tool.ContainerTarget, err error) {
	key := fmt.Sprintf("%s %v %v %v", outcome, t.HostVeth, t.PodAddrs, err)
	if s.resolveLog[req] == key {
		return
	}
	if s.resolveLog == nil {
		s.resolveLog = map[tool.ContainerNic]string{}
	}
	s.resolveLog[req] = key

	attrs := []any{
		slog.String("container_id", req.ContainerId),
		slog.String("pod_interface", req.Nic),
	}
	if t.Name != "" {
		attrs = append(attrs,
			slog.String("pod_uid", t.PodUid),
			slog.Int("pid", t.Pid),
			slog.Int("nsid", t.Nsid),
			slog.String("host_veth", t.Name),
			slog.Int("host_ifindex", t.Ifindex),
			slog.Any("pod_addrs", t.PodAddrs),
		)
	}
	if err != nil {
		attrs = append(attrs, slogx.Error(err))
	}
	if t.Name == "" {
		s.lg.Warn("container host veth "+outcome, attrs...)
		return
	}
	s.lg.Info("container host veth "+outcome, attrs...)
}

// logResolveRound logs a round that cannot run, once until it can again.
func (s *Syncer) logResolveRound(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg == s.resolveRoundErr {
		return
	}
	s.resolveRoundErr = msg
	if err != nil {
		s.lg.Error("resolve container host veths failed, keeping previous targets", slogx.Error(err))
	} else {
		s.lg.Info("resolve container host veths recovered")
	}
}
