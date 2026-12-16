# RFC 0001：Kubernetes DaemonSet 通过宿主机侧 veth 抓取容器流量

状态：Draft
日期：2026-12-07（2026-12-16 补充 OpenShift 实测）
适用范围：`cpdaemon`、镜像构建（cpbuild）以及 Kubernetes DaemonSet 部署

## 摘要

当前容器抓包任务把 `libpcap.netns` 指向目标容器的 network namespace，`cpworker` 用 `setns()` 进入该 namespace 后打开容器内的 `eth0`。这要求 `CAP_SYS_ADMIN`；而把容器 ID 换算成 netns 路径的 `dockerpid`/`cripid` 依赖 Docker/CRI socket。客户不接受在 cloud-probe DaemonSet 中授予 `CAP_SYS_ADMIN`，也不接受挂载 runtime socket。

本 RFC 改为在宿主机 network namespace 中抓 Pod `eth0` 对应的宿主机侧 veth。"容器 ID 到宿主机 veth"的解析不访问任何 runtime，只读 `/proc` 和 rtnetlink：

```text
containerId
    │
    ├─ 扫描 /proc/<pid>/cgroup，按叶子 cgroup 名匹配容器 ID
    │     └─ 得到容器内进程的宿主机 PID（可能多个）
    │
    ├─ RTM_GETNSID + NETNSA_PID
    │     └─ 得到该进程所在 netns 在宿主机 netns 中的 nsid
    │
    └─ RTM_GETLINK dump 宿主机接口
          └─ IFLA_LINK_NETNSID == nsid 的 veth，例如 vetha226a331

cpworker:
    interface = vetha226a331
    netns     = empty
```

解析的三步都不需要任何 capability，也不需要 ptrace 权限。抓包本身需要 `CAP_NET_RAW`。DaemonSet 只保留 `hostNetwork: true`、`hostPID: true` 和 `CAP_NET_RAW`，以非 root 用户运行，删除 `privileged: true` 和全部 runtime socket 挂载。

cpworker 不需要修改。代价落在 cpdaemon 和镜像上：cpdaemon 要负责周期对账、改写方向规则、把 `CAP_NET_RAW` 传给 cpworker；镜像要给 cpdaemon 加文件能力。

本方案是新增模式：cpdaemon 配置 `cpm.worker.container_capture_mode` 默认 `container_nic`，现有部署的行为、任务指纹都不变；只有显式配置 `host_veth` 才走本文的路径。

解析路径已在 Ubuntu（内核 7.0）和 CentOS 7.4 / 7.9（内核 3.10.0-693 / 3.10.0-1160）上以无 capability 的普通用户验证通过。客户的实际平台是 OpenShift（CRI-O、OVN-Kubernetes、SELinux enforcing），已在 OCP 4.20 上端到端验证通过，客户 SCC 节选中的各项无需放宽，见"OpenShift 端到端验证"。

有一个未解决的问题：OVN-Kubernetes 在宿主机侧 veth 上打开了 UDP GRO，Pod 连续发出的 UDP 报文会被合并成一帧抓到，过大的帧还会被截断，见"OVN-Kubernetes 上 UDP 报文被合并和截断"。

## 背景

### 当前容器抓包路径

`cpdaemon` 收到包含 `containerIds` 的策略后，先获取容器的 host PID，再生成 `/proc/<host-pid>/ns/net`。解析入口在 [`syncer.go`](../../cpdaemon/pkg/cpm/syncer.go)：

```go
type Tool interface {
    GetContainerHostPid(containerId string) (int, error)
    GetKvmInstances() ([]string, error)
    GetKvmInstanceNics(instanceName string) ([]string, error)
}
```

[`tool.go`](../../cpdaemon/pkg/tool/tool.go) 的 `GetContainerHostPid` 依次尝试 `dockerpid`、`cripid`、自定义脚本，三者都依赖 runtime socket。[`worker_task_builder.go`](../../cpdaemon/pkg/cpm/worker_task_builder.go) 的 `addContainerId()` 随后生成：

```go
hostPid, err := b.tool.GetContainerHostPid(containerId)
item := taskItem{
    typ:     TaskTypeContainer,
    nicName: nic,
    netns:   fmt.Sprintf("/proc/%d/ns/net", hostPid),
}
```

cpworker 在 [`libpcap.c`](../../cpworker/src/libpcap.c) 中：

1. 保存自己的 network namespace；
2. 调用 `setns()` 进入目标 namespace；
3. 对目标 namespace 中的 `eth0` 调用 `pcap_create()` 和 `pcap_activate()`；
4. 设置 BPF；
5. 恢复原来的 network namespace。

`setns()` 需要 `CAP_SYS_ADMIN`。`CAP_NET_RAW` 只负责创建 packet socket，不能替代它。

容器任务只在策略版本变化时构建一次（`syncer.applyStrategy`）。策略未变时，cpdaemon 只为 KVM 实例做周期检查（`updateIfInstanceChanged`），容器没有对应机制。cpworker 遇到 `pcap_next_ex` 错误只记录日志，不退出也不上报。

### Kubernetes 部署现状

当前 DaemonSet 清单为 `cpbuild/jenkins/deploy/k8s/cloud-probe-daemonset.yaml`，关键配置：

```yaml
hostNetwork: true
hostPID: true
securityContext:
  privileged: true
```

同时挂载了 Docker、containerd 和 CRI-O socket。`privileged: true` 隐含授予了 `CAP_SYS_ADMIN` 在内的全部能力。

### CPM 下发的内容

以下依据客户所用 CPM 2.3.0.1-uob（分支 `release/uob-v2.3.0`）的代码，`2.5/develop` 在这些点上相同。CPM 对每个 Pod 只下发一个容器 ID，取自 `status.containerStatuses[0].containerID`，不带 Pod UID 和 Pod IP。CPM 只去掉 `docker://` 前缀，`containerd://`、`cri-o://` 原样下发；cpdaemon 的 `decodeContainerId` 去掉 `://` 之前的部分。策略设置了网卡名（`networkInterfaceName`）时，ID 编码为 `<containerId>_<nic1>_<nic2>`，未设置时 cpdaemon 默认 `eth0`。该容器重启换 ID 时，CPM 先删后加，策略版本加 2。`reqPatternType`、`reqPattern`、`bpf`、`cpuLimit` 都没有服务端默认值，完全取决于用户在策略上的配置。

CPM 在这条链路上有几处已知问题，需要 CPM 修复，cpdaemon 不做针对处理：

| 问题 | container_nic 模式 | host_veth 模式 |
| --- | --- | --- |
| Pod 端口变化时漏掉容器重启事件（`KubernetesSubscribe.updatePod` 的括号错误），新 ID 不下发、旧 ID 残留 | 旧 PID 消失，抓包中断 | veth 仍在则沿用，抓包不受影响 |
| `containerIds` 可能重复 | 重复任务 | 同 veth 去重 |
| 设置了网卡名时，重启事件按裸 ID 增删：带后缀的旧 ID 残留，新 ID 不带后缀 | 旧 ID 失效 | 旧 ID 沿用原网卡；新的裸 ID 默认抓 `eth0`。网卡不是 `eth0` 时（如 Multus 的 `net1`）会多抓一块未要求的网卡 |

### 客户的 SCC 约束

客户确认的自定义 SCC（节选）：

```text
allowPrivilegedContainer: false
allowHostNetwork: true
allowHostPID: true
allowHostDirVolumePlugin: false
allowedCapabilities: [NET_RAW]
seccompProfiles: [runtime/default]
readOnlyRootFilesystem: true
allowPrivilegeEscalation: false
runAsUser: MustRunAsNonRoot
```

各项对本方案的含义：

| SCC 项 | 含义 |
| --- | --- |
| `allowHostDirVolumePlugin: false` | 不能挂任何 hostPath，因此也不能挂 runtime socket。本方案只走 `/proc`、netlink 和 socket，不读节点文件，不受影响 |
| `MustRunAsNonRoot` | 非 root 进程 execve 后能力清零，`capabilities.add` 不会自动生效，见"非 root 下的能力传递" |
| `allowPrivilegeEscalation: false` | 运行时设置 `no_new_privs`，文件能力不能让子进程获得父进程没有的能力 |
| `readOnlyRootFilesystem: true` | cpdaemon 的 uuid、pid、配置、控制 socket 都要改到 emptyDir |
| `seccompProfiles: runtime/default` | `AF_PACKET`、`AF_NETLINK` 在默认 profile 白名单内；本方案不再调用 `setns` |

SCC 的 `volumes` 列表是否允许 emptyDir，节选中没有给出，需要向客户确认。在 OCP 4.20 上用只含 `emptyDir` 的 `volumes` 列表实测可以准入，不需要其它卷类型。

## 目标

1. DaemonSet 不挂载 Docker、containerd、CRI-O socket；
2. DaemonSet 不授予 `CAP_SYS_ADMIN`，不使用 `privileged: true`；
3. 满足上面的 SCC：非 root、只读根文件系统、无 hostPath、禁止提权；
4. 保留 `containerIds` 策略入口，保留 libpcap 实时抓包和现有输出路径；
5. 不修改 CNI，不修改客户业务 Pod；
6. Pod 重启、容器重启、veth 重建可以被检测并自动恢复；
7. 兼容 Docker、containerd、CRI-O，兼容 cgroup v1 和 v2；
8. 兼容 CentOS 7（内核 3.10）到当前主流内核。

## 非目标

- 不改变 libpcap 的抓包格式和输出 wire format；
- 不处理非 veth 的 CNI 数据路径（macvlan、ipvlan、SR-IOV、netkit）；
- 不支持宿主机 veth 不承载双向流量的数据面（Calico eBPF 的 redirect-to-peer、Cilium eBPF host routing），见"异常和边界条件"；
- 不去掉 `hostPID: true`；
- 不修改 cpworker；
- 不改变 CPM 与 cpdaemon 之间的策略协议。

## 术语

| 术语 | 含义 |
| --- | --- |
| Pod interface | Pod network namespace 中的接口，通常为 `eth0` |
| Host veth | Pod 接口对应的宿主机侧 veth，例如 `vetha226a331` |
| ifindex | 网络接口在所属 netns 内的数字索引 |
| iflink（`IFLA_LINK`） | 接口对端的 ifindex；宿主机 veth 的 iflink 是 Pod 内 `eth0` 的 ifindex |
| nsid | 某个 netns 在另一个 netns 中的数字标识，由 `RTM_GETNSID` 查询 |
| `IFLA_LINK_NETNSID` | link dump 中 veth 对端所在 netns 的 nsid |
| host_veth 模式 | 容器任务只抓宿主机侧 veth，不设置 `libpcap.netns` |
| container_nic 模式 | 现有方式，cpworker `setns()` 进入容器的 netns 抓容器自己的网卡（如 `eth0`） |

## 原理

### host-veth 抓包模型

普通 Kubernetes bridge/veth 网络：

```text
Pod network namespace                  Host network namespace

eth0  <──────────── veth pair ────────>  vethXXXX
  │                                      │
  └─ Pod 进程                           └─ cni0/bridge/host network
```

进出 Pod 的报文都经过这对 veth。对普通 bridge/veth CNI，Pod 内 `eth0` 和宿主机侧 veth 看到相同的二层报文。宿主机出口网卡可能在之后做 SNAT，与 veth 的 NAT 视角不同；本方案抓的是 veth，不是宿主机物理出口网卡。

host_veth 模式的数据流：

```text
Pod process
    │
    ▼
Pod eth0 ─── veth pair ─── host vethXXXX
                              │
                              ▼
                       libpcap / AF_PACKET
                              │
                              ▼
                          cpworker output
```

DaemonSet 使用 `hostNetwork: true`，cpworker 启动时已经位于宿主机 netns，可以直接打开 `vethXXXX`，整个运行期间不切换 namespace。剩下的问题只是"给定容器 ID，哪个宿主机 veth 是它的"，下面各节回答这个问题。

### 为什么容器内能扫描到其他容器的进程

`/proc` 按挂载者所在的 PID namespace 渲染。`hostPID: true` 让 cloud-probe 容器留在宿主机 PID namespace，它挂载的 `/proc` 与宿主机一致，节点上每个 Pod 的每个进程都有 `/proc/<pid>/` 目录。当前 DaemonSet 已经启用 `hostPID: true`，这不是新增要求。

### 为什么 `/proc/<pid>/cgroup` 里有容器 ID

kubelet 让 runtime 为每个容器建一个 cgroup，路径由 Pod UID 和容器 ID 拼成。10.1.1.48 实测：

```text
11:pids:/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod3f6d9d94_0bb2_49b2_bc00_4c52828891ba.slice/docker-fd1ee18b554b3735ead545985936f5bb2b490b0f0264e94b415aa1b5418eb315.scope
```

各 runtime 的叶子名：

| runtime / driver | 叶子 cgroup 名 | 来源 |
| --- | --- | --- |
| Docker, systemd driver | `docker-<id>.scope` | 10.1.1.48 实测 |
| containerd CRI, systemd driver | `cri-containerd-<id>.scope` | 172.16.202.152 实测 |
| Docker / containerd, cgroupfs driver | `/kubepods/.../<id>` | 文档 |
| CRI-O, systemd driver | `crio-<id>.scope` | OCP 4.20 实测 |

`/proc/<pid>/cgroup` 权限为 0444，内核不做 ptrace 检查，任何用户都可读。与之对比，`/proc/<pid>/ns/net`、`environ`、`root` 要求 `ptrace_may_access`，对不同 uid 的进程会被拒绝。

容器 ID 也会出现在不属于容器本身的 cgroup 里。OpenShift 的 CRI-O 配置为 `conmon_cgroup = "pod"`，每个容器的 conmon 进程位于同一个 Pod slice 下的 `crio-conmon-<id>.scope`。conmon 先于容器进程启动，并且留在宿主机 netns。如果按子串匹配并取最小 PID，会选中 conmon。所以匹配必须认叶子名，不能只找子串。

### 为什么 `RTM_GETNSID` 不需要权限

内核 `rtnl_net_getid()`（`net/core/net_namespace.c`）接受 `NETNSA_PID`、`NETNSA_FD` 或 `NETNSA_NSID`，返回目标 netns 在调用者 netns 中的 nsid。rtnetlink 只对非 GET 类消息要求 `CAP_NET_ADMIN`，所以 `RTM_GETNSID` 不需要能力，分配新 id 的 `RTM_NEWNSID` 才需要。`NETNSA_PID` 走 `get_net_ns_by_pid()`，内部用 `find_task_by_vpid()` 直接取 `task->nsproxy->net_ns`，没有 `ptrace_may_access()`。因此只要 PID 在调用者的 PID namespace 内可见（hostPID 保证），任何用户都能查到 nsid。

`RTM_GETNSID` 和 `IFLA_LINK_NETNSID` 在主线内核 4.0 引入，RHEL 7 内核已回合，3.10.0-693 实测可用。

### 为什么宿主机 link dump 带 nsid

`rtnl_fill_ifinfo()` 对 veth 填充 `IFLA_LINK_NETNSID`，表示对端接口所在 netns 的 nsid。若该 netns 尚未分配 nsid，dump 时内核通过 `peernet2id_alloc()` 按需分配，而 `RTM_GETNSID` 不会分配。所以解析顺序必须是先 dump 宿主机接口，再查询 PID 的 nsid，否则后者可能返回 `-1`（`NETNSA_NSID_NOT_ASSIGNED`）。

`IFLA_LINK`（即 `iflink`）单独不足以定位：每个 Pod 的 `eth0` 在各自 netns 里通常都是 ifindex 2，所有宿主机 veth 的 `iflink` 都是 2。10.1.1.48 实测四个 veth 的 peer ifindex 全是 2，只有 nsid 能区分。

### 为什么能读到 Pod 侧的接口和地址

`/proc/<pid>/net/` 按该进程所在的 netns 渲染，目录和其中的文件都是全局可读，没有 ptrace 检查。在内核 3.10 的真实 Pod 和内核 7.0 的测试 netns 上，以无关 uid 实测均可读：

| 文件 | 能得到什么 |
| --- | --- |
| `/proc/<pid>/net/igmp` | Pod 内每个接口的 ifindex 和名称 |
| `/proc/<pid>/net/fib_trie` | Pod 的本地 IPv4 地址（`host LOCAL` 条目） |
| `/proc/<pid>/net/if_inet6` | Pod 每个接口的 IPv6 地址 |
| `/proc/<pid>/net/route` | Pod 内每个接口的直连网段 |

本方案用它做两件事：用 Pod 侧 ifindex 交叉验证命中的 veth；取 Pod IP 来改写方向规则。

## 方案设计

### 1. 节点索引：一次扫描 `/proc`

新增 `cpdaemon/pkg/tool/proc.go`。每轮解析对 `/proc/[0-9]*/cgroup` 做一次全量扫描，建出"容器 ID 到 PID 集合"的索引，供本轮所有容器共用。不按容器逐个扫描。

匹配规则：

1. 策略中的 `containerId` 去掉 `://` 之前的前缀，校验为 12 到 64 位小写十六进制，不合格的条目告警并跳过。三种 runtime 生成的 ID 都是 64 位十六进制；限制最短 12 位，是为了防止过短的串按前缀命中别的 Pod 的容器；
2. 把 cgroup 路径按 `/` 切分，只看每一段；
3. 某一段满足以下之一即命中：整段等于 64 位容器 ID；或形如 `<前缀>-<ID>.scope` / `<前缀>-<ID>`，前缀为 `docker`、`cri-containerd`、`crio` 之一；
4. 策略给出的是短 ID 时，按 ID 部分的前缀比较；
5. `crio-conmon-<ID>.scope` 等其它形式一律不算命中。

按路径段比较而不是比较整条路径，是因为 cgroup v2 下容器若有私有 cgroup namespace，读到其他进程的路径会带 `/../..` 前缀，例如 `0::/../../kubepods.slice/.../crio-<id>.scope`，叶子段不受影响。

一个容器的全部命中 PID 都保留，交给下一步逐个验证，不预先挑选。同时记录路径里的 `pod<uid>` 段，用于日志。

容器没有任何进程时（已退出、CrashLoopBackOff 间隙、Created 状态）返回 `ErrContainerNotRunning`。

### 2. PID 到宿主机 veth

新增 `cpdaemon/pkg/tool/netlink_linux.go`：

```go
type HostVeth struct {
    Name    string
    Ifindex int
}

// ResolveHostVeth 返回 pids 所在 netns 的 Pod 接口 podIf 在宿主机侧的 veth。
func ResolveHostVeth(pids []int, podIf string) (HostVeth, error)
```

步骤：

1. `RTM_GETLINK` dump 当前（宿主机）netns 的所有接口，只保留 `IFLA_INFO_KIND` 为 `veth` 的，收集 `IFLA_IFNAME`、ifindex、`IFLA_LINK`、`IFLA_LINK_NETNSID`。每轮解析只 dump 一次；
2. 对候选 PID 逐个处理，直到有一个成功：
   1. 读 `/proc/<pid>/cgroup` 和 `/proc/<pid>/stat` 的启动时间，并要求 cgroup 仍指向该容器，否则换下一个 PID；
   2. `RTM_GETNSID` 带 `NETNSA_PID = pid`，取 `NETNSA_NSID`。nsid 为 `-1` 则换下一个 PID；
   3. 在第 1 步结果中找 `IFLA_LINK_NETNSID == nsid` 的 veth，没有则换下一个 PID；
   4. 读 `/proc/<pid>/net/igmp` 得到 `podIf` 在 Pod 内的 ifindex，要求它等于命中 veth 的 `IFLA_LINK`；再读 Pod 地址（见"方向识别和 `nic.<网卡>` 宏的改写"）。多网卡 Pod（Multus）有多个同 nsid 的 veth，靠 ifindex 选出正确的一个；单网卡 Pod 靠它做校验；
   5. 再读一次 cgroup 和启动时间，与第 1 步不一致则丢弃本 PID 的结果，换下一个 PID；
3. 全部 PID 都没有成功，返回 `ErrNoHostVeth`。

第 2.1 步和第 2.5 步防止 PID 被复用。PID 只是一个数字，不是进程句柄：进程退出后，这个数字可能分给别的 Pod 的进程，此时按它查 nsid、读 `/proc/<pid>/net/`，会把别的 Pod 的 veth 和地址算给本容器，抓包照常却抓错了 Pod，且不报错。复用可能发生在两个时间段：一是从扫描 `/proc` 到开始处理该 PID 之间，可长达数秒，由第 2.1 步核对 cgroup 仍属于该容器来排除；二是处理该 PID 的过程中，由第 2.5 步核对进程身份未变来排除，比对区间覆盖查 nsid 和读 `/proc/<pid>/net/` 的全部读取。启动时间以时钟滴答计，同一 PID 先后两个进程的启动时间不会相同。`pidfd` 能给出稳定的进程句柄，但要求内核 5.3 及以上，`RTM_GETNSID` 也不接受它；打开 `/proc/<pid>/ns/net` 要过 ptrace 检查，都不可用。

nsid 为 `-1` 有三种可能：hostNetwork Pod；Pod 使用非 veth 网络；该进程在容器内又建了自己的 netns（浏览器沙箱、嵌套运行时）。逐个 PID 尝试可以排除第三种。前两种对本方案都是"不支持"，统一报 `ErrNoHostVeth`，不断言是 hostNetwork。

实现用标准库 `syscall.NetlinkRIB` 和 `golang.org/x/sys/unix` 手写这两条 rtnetlink 请求（`pkg/tool/netlink_linux.go`），不引入新依赖；非 Linux 平台编译为返回错误的桩（`netlink_other.go`），因为 cpdaemon 也构建 darwin 和 windows 版本。`/proc` 读取与解析在 `pkg/tool/proc.go`，编排在 `pkg/tool/hostveth.go`。

### 3. 周期对账

现有容器任务只在策略版本变化时构建一次，解析失败、veth 重建、容器重启都没有后续处理。host_veth 模式新增对账，挂在 `applyStrategy` 的"策略未变"分支，与 KVM 实例检查合并为一次 `updateIfTargetsChanged`：每个策略同步周期（默认 15 秒）执行一次，KVM 实例或容器目标任一变化时只调一次 `workerMgr.Update`。

- 内存熔断处于 Tripped/Fused 时整个分支提前返回，对账也跳过，与 KVM 检查一致；
- worker 死亡需要重启的那一轮，先重新解析再 `CreateIfDead`；
- 策略版本变化时解析一次，结果直接用于 `Update`。

每轮对账：

1. 扫描一次 `/proc`，dump 一次接口，解析策略里的每个 `(containerId, nic)`；
2. 得到"解析结果"：每个目标的 veth 名、ifindex、Pod IP；
3. 与当前 worker 所用的解析结果比较（只比较 veth 名、ifindex 和 Pod 地址；容器重启后 PID、nsid 变化但 veth 不变，不触发更新），不同则调用 `workerMgr.Update` 重建任务并 reload。

规则：

- **ifindex 进入任务指纹。** 指纹由 Go 侧按 json tag 反射计算，`json:"-"` 的字段不参与，所以不在 `worker.TaskConfig` 上加字段。`workerTaskBuilder` 内部把每个任务存为 `builtTask{cfg, fpExtra}`，host_veth 任务的 `fpExtra` 为 `{"host_ifindex": "<N>"}`，`build()` 计算指纹前把它并入 `FingerPrintLables()` 的结果。下发给 cpworker 的 JSON 不变；其它任务的 `fpExtra` 为空，指纹与现在相同。每个 `(容器, 网卡)` 是一个任务、各带自己的 ifindex，多网卡互不影响。veth 同名重建时指纹改变，cpworker 会销毁旧任务并新建，而不是复用已经失效的抓包句柄。
- **解析失败但 veth 还在，保留任务。** 某个容器本轮解析失败，而它上一轮命中的 veth（同名且同 ifindex）仍在宿主机上，则沿用上一轮结果。veth 的生命周期等于 Pod sandbox，只要它还在，Pod 就没有被删除，继续抓是正确的。这使业务容器重启期间抓包不中断，并且不依赖 pause 进程存在（OpenShift 默认没有 pause 进程）。
- **同一 veth 只建一个任务。** 同一条策略内，多个 `containerId` 解析到同一个 veth（同一 Pod 的多个容器，或容器重启后新旧 ID 并存）时按 `containerIds` 顺序只保留第一个，避免重复抓包；被去重的条目照常占用观察点序号（`obsIdx`）。不同策略的输出不同，各自保留任务。
- **只在结果变化时记日志。** 某个目标的解析结果新建、变更、沿用上一轮或失败时，记录 containerId、Pod UID、Pod 接口、命中的 PID、nsid、宿主机 veth 名和 ifindex，失败时附错误。结果与上一轮相同时不记录，避免每个周期刷屏。

对账也是解析失败的重试机制：本轮失败且没有可沿用的结果，下一轮自动再试，不需要等 CPM 改策略版本。

开销：172.16.202.152（219 个进程）上读取全部 `/proc/<pid>/cgroup` 一次的耗时低于计时精度。大节点上的耗时在实现阶段补测。

### 4. `Tool` 接口与任务构建

`Tool` 接口新增一个解析入口，返回本轮全部目标的解析结果：

```go
type ContainerTarget struct {
    HostVeth                // Name、Ifindex
    PodAddrs []netip.Addr   // Pod 接口地址，IPv4 在前
    PodUid   string         // 以下仅用于日志
    Pid, Nsid int
}

type ContainerResolution struct {
    Targets   map[ContainerNic]ContainerTarget
    Errors    map[ContainerNic]error
    HostVeths []HostVeth    // 本轮宿主机上全部 veth，供"veth 仍在则沿用"判断
}

ResolveContainerTargets(reqs []ContainerNic) (ContainerResolution, error)
```

解析只由 syncer 调用。syncer 持有上一轮结果并应用沿用规则，把结果放进 `NodeTargets{Instances, Containers}`，作为参数传给 `workerMgr.Update` / `CreateIfDead`（替代原来的 `activeInstances`），再传进 `workerTaskBuilder`。`container_nic` 模式不解析，builder 仍按原路径调用 `GetContainerHostPid`。

host_veth 模式下，builder 为每个容器网卡生成：

```go
item := taskItem{
    typ:         TaskTypeContainer,
    nicName:     target.Name,     // 宿主机 veth
    obsIdx:      obsIdx,
    dumpSubDirs: []string{containerId, nic},
    pod:         &podInterface{nic: nic, addrs: target.PodAddrs},
}
```

生成的 cpworker 任务：

```json
{
  "capturer": {
    "type": "libpcap",
    "libpcap": { "interface": "vetha226a331" }
  }
}
```

`netns` 必须为空。cpworker 现有 libpcap 实现已支持在当前 netns 按接口名调用 `pcap_create()`，无需修改。`host_veth` 模式下解析失败不得回退到 `/proc/<pid>/ns/net`，否则 cpworker 仍会触发 `setns()` 并因缺少 `CAP_SYS_ADMIN` 失败。

### 5. 方向识别和 `nic.<网卡>` 宏的改写

cpworker 有两处逻辑以"抓包网卡就是 Pod 的网卡"为前提，在宿主机 veth 上结果不同：

- `req_pattern` 的 `auto` 模式用抓包网卡自己的 MAC 判断方向：源 MAC 等于它就是发出，否则是收到。宿主机 veth 的 MAC 不是 Pod 的 MAC，所有包都被判成收到；
- `req_pattern` 自定义规则和 `bpf` 里的 `nic.<网卡>` 宏，在 cpworker 当前 netns 里取该网卡的 IP。在宿主机 netns 里 `nic.eth0` 取到的是节点自己的地址，或者网卡不存在而报错。

方向会写入 GRE key、VXLAN VNI 和 ZMQ 头，判不出方向的包会被输出模块丢弃。用同一组 ping 对真实 cpworker 实测：

| 抓包位置和 `req_pattern` | Pod 发出的包 | 发给 Pod 的包 |
| --- | --- | --- |
| Pod netns 内 `eth0`，`auto`（现状） | OUTGOING | INCOMING |
| 宿主机 veth，`auto` | INCOMING | INCOMING |
| 宿主机 veth，`custom: host nic.eth0` | 全部丢弃 | 全部丢弃 |
| 宿主机 veth，`custom: host <Pod IP>` | OUTGOING | INCOMING |

处理方式是在 cpdaemon 生成任务时改写，cpworker 不动：

| 策略内容 | host_veth 模式下生成的任务 |
| --- | --- |
| `reqPatternType = AUTO` | `custom`，规则为该 Pod 接口全部地址的 `host <地址>` 用 `or` 连接，IPv4 在前，例如双栈为 `host <IPv4> or host <IPv6>` |
| 自定义规则或 `bpf` 中的 `nic.<网卡>` | 替换成该 Pod 接口的地址字面量，优先 IPv4 |
| 不含上述内容 | 原样下发 |

Pod 地址从 `/proc/<pid>/net/fib_trie`（IPv4，排除 127.0.0.0/8）和 `/proc/<pid>/net/if_inet6`（IPv6，排除 link-local）读取。`fib_trie` 不标明地址属于哪个接口，IPv4 地址按以下顺序归属：

1. 按 `/proc/<pid>/net/route` 里包含该地址的最长直连网段，归到该网段所在的接口。flannel、OVN-Kubernetes 等按节点网段分配地址的 CNI 走这一步，多网卡 Pod 的地址也靠它不归错；
2. 没有直连网段包含该地址时，说明它是 `/32` 地址（Calico、Cilium、AWS VPC CNI），内核不为 `/32` 建网段路由。这时把它归到默认路由所在的接口，前提是：有默认路由的接口里，恰好只有一个自己不通过直连网段持有任何地址；
3. 其余情况不归属。例如 Multus 把默认路由改到了 `net1` 上，`net1` 持有自己的 `/24` 地址，就无法判断 `/32` 属于哪个接口。归错地址会在没有任何告警的情况下设出错误的方向规则；缺少地址则会明确告警。

只有需要地址的改写才要求有地址：`reqPatternType = AUTO`，或自定义规则、`bpf` 中含 `nic.<网卡>`。这两种情况取不到地址时，该任务不下发并记录告警，不允许带着未替换的宏下发。其它策略不依赖 Pod 地址，照常下发。

`nic.<网卡>` 宏的识别与 cpworker 一致：在开头或空白、括号之后出现，到空白、括号或结尾为止；替换为该网卡的第一个地址（IPv4 优先），与 cpworker 用 `getifaddrs` 取址的顺序相同。cpdaemon 只知道被抓的那个 Pod 接口的地址，所以宏只能指向它；指向其它网卡（如 eth0 任务里写 `nic.net1`）时该任务不下发并告警，而不是按错误的地址过滤。

与原语义的一处差别：`auto` 原本按 MAC 判断，ARP 等非 IP 帧也有方向；改写成按 IP 判断后，非 IP 帧判不出方向，会被丢弃。

### 6. 非 root 下的能力传递

Kubernetes 的 `capabilities.add` 只把能力写进 bounding、permitted、effective 集，CRI-O 和 containerd 都不写 ambient 集。非 root 进程 execve 一个没有文件能力的程序后，permitted 和 effective 清零。`allowPrivilegeEscalation: false` 设置的 `no_new_privs` 又禁止通过文件能力获得父进程没有的能力。

模拟运行时的降权做了实测（uid 非 0，bounding、permitted、effective 只有 `NET_RAW`，`no_new_privs=1`，内核 7.0）：

| 镜像怎么做 | cpworker 打开 `AF_PACKET` |
| --- | --- |
| 什么都不做 | EPERM |
| 只给 cpworker 加文件能力 | EPERM，被 `no_new_privs` 拦截 |
| cpdaemon 和 cpworker 都加文件能力 | 能打开，但 cpworker 进入 secure-exec，`LD_LIBRARY_PATH` 失效，加载不到随包的 `libpcap.so.1` |
| 只给 cpdaemon 加文件能力，按现有方式 fork/exec | EPERM |
| 只给 cpdaemon 加文件能力，并用 ambient 传给 cpworker | 成功，`LD_LIBRARY_PATH` 仍有效 |
| 入口先经过一层 shell | EPERM |

因此：

1. 镜像构建时执行 `setcap cap_net_raw+p /usr/local/cloud-probe/bin/cpdaemon`。用 `+p` 而不是 `+ep`：带 effective 位时，如果 Pod 没有授予 `NET_RAW`，cpdaemon 本身会 exec 失败；`+p` 在这种情况下仍能启动，只是没有该能力。两种情况都已实测；
2. cpdaemon 启动 cpworker 时，若自身**不是 root（euid ≠ 0）且** permitted 集含 `CAP_NET_RAW`，设置 `SysProcAttr.AmbientCaps = [CAP_NET_RAW]`（`pkg/worker/caps_linux.go`）。条件按进程实际身份判断，不按 `container_capture_mode`：root 的子进程本来就带全部能力，不需要 ambient，而在不支持 ambient 的老内核上请求 ambient 会让 fork/exec 失败，所以裸金属和 privileged 部署（root）一律不设，保持现状；permitted 集不含该能力时设置同样会失败，也不设，cpworker 能启动、打开抓包 socket 时报 EPERM；
3. DaemonSet 的 `command` 必须直接是 `cpdaemon`，中间不能有 shell 或其它没有文件能力的程序；
4. 不给 cpworker 加文件能力；
5. 镜像构建和推送后用 `getcap` 确认文件能力还在，它存放在扩展属性里，部分构建或拷贝方式会丢失。

cpdaemon 是静态链接的 Go 程序，进入 secure-exec 不影响它自身的加载。非容器部署（以 root 运行）不受影响。

**这条链依赖运行时把 `capabilities.add` 写进非 root 进程的 permitted 集。** `no_new_privs` 下，文件能力给出的 permitted 是"文件声明的能力"与"exec 前进程已有的 permitted"的交集。实测：

| 运行时 | 非 root 容器进程 exec 前的 permitted | `allowPrivilegeEscalation: false` 下 cpdaemon 的 `CapPrm` | 结果 |
| --- | --- | --- | --- |
| containerd 1.6.14（172.16.202.152） | 含 `NET_RAW` | `NET_RAW` | 抓包正常 |
| Docker 20.10.17 + dockershim（172.16.202.26） | 空 | 空 | cpworker `socket: Operation not permitted` |
| Docker 20.10.17，`allowPrivilegeEscalation: true` | 空 | `NET_RAW`（不受 `no_new_privs` 限制，直接取文件能力） | 抓包正常 |
| CRI-O 1.33.13（OCP 4.20） | 含 `NET_RAW`（由 `CapPrm` 反推） | `NET_RAW` | 抓包正常 |

所以 Docker 运行时的集群需要 `allowPrivilegeEscalation: true`，其余保持不变；这只影响能否获得镜像里声明的 `NET_RAW`，不会得到更多能力。客户的 OpenShift 用 CRI-O，实测 `allowPrivilegeEscalation: false` 可用；客户的版本与实测版本不同时，部署后先确认 cpdaemon 的 `CapPrm` 含 `NET_RAW`（`grep Cap /proc/<cpdaemon 的 PID>/status`）。

### 7. 模式配置

cpdaemon 配置增加 `cpm.worker.container_capture_mode`（环境变量 `CPDAEMON_CPM_WORKER_CONTAINER_CAPTURE_MODE`），显式选择容器任务的抓包方式，避免解析失败时意外走到 `setns()`。只影响容器任务（策略的 `containerIds`），按网卡名和 KVM 实例的任务不受影响。取值之外的值启动时报错：

| 取值 | 容器任务 | 解析方式 | 权限 |
| --- | --- | --- | --- |
| `container_nic`（默认） | 进入 `/proc/<pid>/ns/net` 抓容器自己的网卡 | dockerpid / cripid / 脚本 | `CAP_SYS_ADMIN`，runtime socket |
| `host_veth` | 宿主机 veth | `/proc` 扫描 + netlink，周期对账 | `CAP_NET_RAW`，hostPID |

`container_nic` 适用于任何运行时、任何网卡类型，也不限于 Kubernetes，所以只说容器、不说 Pod，网卡用泛称；`host_veth` 只适用于 veth 类 CNI，名字写明了抓的是宿主机侧的 veth。配置名用 `mode` 而不是 `target`，是为了将来的方式不受"抓哪块网卡"这一种划分的限制：支持非 veth 的 CNI（如抓 macvlan/ipvlan 的父网卡、抓网桥），或换用别的抓包机制，都作为新的取值加入。每种方式都显式配置，不在已有的取值里静默回退到别的抓法，例如 `host_veth` 找不到 veth 时不改抓父网卡。

Kubernetes DaemonSet 固定 `host_veth`。非 Kubernetes 的 Docker 单机部署可继续用 `container_nic`。`dockerpid`、`cripid` 和 `get_container_host_pid_script` 在 `host_veth` 模式下不再参与解析。

CPM 下发 `cpuLimit` 时，cpdaemon 要在 `/sys/fs/cgroup` 下建 cgroup，失败会停掉 worker（限不住 CPU 就不抓），错误还会让 syncer 每个周期重试同一份策略。非特权容器里该目录只读。`host_veth` 模式下，建 cgroup 因只读（`EROFS`）或无权限（`EACCES`/`EPERM`）失败时只记录告警，不停 worker，策略按应用成功处理；CPU 上限由 DaemonSet 的 `resources.limits` 承担。其它错误和 `container_nic` 模式保持现状。

## Kubernetes 部署

新增清单 `cpbuild/jenkins/deploy/k8s/cloud-probe-daemonset-host-veth.yaml`。现有的 `cloud-probe-daemonset.yaml`（privileged、挂 socket、`container_nic` 模式）和 sidecar 清单保持不变。

```yaml
spec:
  hostNetwork: true
  hostPID: true
  containers:
  - name: cloud-probe
    command: ["cpdaemon", "server"]
    securityContext:
      privileged: false
      runAsNonRoot: true
      runAsUser: <专用的非 0 UID>
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
        add: ["NET_RAW"]
      seccompProfile:
        type: RuntimeDefault
    workingDir: /var/run/cloud-probe
    env:
    - name: CPDAEMON_CPM_WORKER_CONTAINER_CAPTURE_MODE
      value: host_veth
    - name: CPDAEMON_CPM_REG_UUID_FILE
      value: /var/run/cloud-probe/uuid
    volumeMounts:
    - name: run
      mountPath: /var/run/cloud-probe
  volumes:
  - name: run
    emptyDir: {}
```

相对当前 DaemonSet 的改动：

- 删除 `containerd-socket`、`docker-socket`、`cri-socket` 三个 volume 及其 mount，删除 `CONTAINERD_SOCKET`、`DOCKER_SOCKET`、`CRIT_SOCKET` 环境变量；
- 镜像没有设置 `USER`，默认以 root 运行，必须在这里指定 `runAsUser`。UID 的选择见"安全模型"；
- 下列路径默认落在只读的根文件系统上，全部改到 emptyDir：`workingDir` 设为 emptyDir，三个相对路径随之落入；`uuid_file` 是绝对路径，用环境变量改。

| 配置项 | 默认值 |
| --- | --- |
| `cpm.reg.uuid_file` | `/usr/local/bin/uuid` |
| `cpm.worker.pid_file` | `cpm-worker.pid`（相对工作目录） |
| `cpm.worker.config_file` | `cpm-worker.json`（相对工作目录） |
| `cpm.worker.control.unix.path` | `cpm-worker.sock`（相对工作目录） |

- emptyDir 随 Pod 重建清空，uuid 按默认的 `random` 重新生成，因此 Pod 重建后 uuid 会变，容器重启时不变。这不影响 CPM：DaemonSet 部署时 CPM 按 `platform_id + node_name` 认采集器（`DaemonServiceImpl.prepareRegister`），uuid 变化只会更新该记录的 `pauuid` 字段。当前 privileged 清单把 uuid 写在容器可写层，容器重启就会变，比这里更频繁；
- 镜像内的二进制、库和 `/opt/cloud-probe/keystore.p12` 必须对该 UID 可读，构建时检查。

## 安全模型

本方案的节点级暴露面是 `hostPID` 加 `CAP_NET_RAW`：

- 容器能看到宿主机全部进程的 PID、`comm`、命令行、`cgroup`、`stat` 等世界可读信息；
- 能读每个 Pod 的 `/proc/<pid>/net/`：接口、地址、路由表、ARP 表、接口计数；
- 没有 `CAP_SYS_PTRACE`，对其它 uid 的进程读不到内存、`environ`、fd、`ns/*`，也不能发信号；
- 没有 `CAP_SYS_ADMIN`，不能 `setns`、`mount`；
- 没有 runtime socket，不能创建容器、执行命令、读容器文件系统；
- `CAP_NET_RAW` 只允许在宿主机 netns 打开 packet socket 和 raw socket，这是抓包和 GRE 输出本身的要求。

两点必须向客户说明：

**UID 必须在节点上唯一。** 上面"读不到、不能发信号"只对不同 uid 的进程成立。内核判断信号和 `/proc` 敏感文件的权限时只比较数字 UID，不区分容器。实测同 UID 时可以发信号、读 `environ`、经 `/proc/<pid>/root` 浏览对方文件系统；在测试集群的真实 Pod 上，uid 33 对 apache worker 的 `kill -0` 被允许。方向是 cloud-probe 能影响别人：业务 Pod 没有 hostPID，看不到 cloud-probe 的进程。这不影响抓包功能，但影响对客户的安全承诺。`runAsUser` 应取 cloud-probe 所在 namespace 的 UID 区间内的值，或与客户约定的专用值，不要用 1000、1001、65534 这类常见值。

**CRI-O 下该 Pod 不受 SELinux 约束。** CRI-O 对 hostPID 或 hostIPC 的 Pod 清空进程标签，容器以 `spc_t` 运行；hostNetwork 在默认配置下也是如此。这是 `/proc` 扫描能通过 SELinux 的原因，也意味着 OpenShift 的 SELinux 隔离对这个 Pod 不起作用，剩下的隔离只有 UID 和 capability。当前的 `privileged` 部署同样是 `spc_t`，所以这不是新增暴露，但不应被描述成"受 SELinux 约束"。OCP 4.20 实测：节点 SELinux 为 Enforcing，SCC 的 `seLinuxContext` 设为 `MustRunAs`，cpdaemon 和 cpworker 的标签仍是 `system_u:system_r:spc_t:s0`，业务容器是 `container_t`。

与当前 `privileged: true` 加 runtime socket 的部署相比，是从节点 root 降到"进程和 Pod 网络信息可见加抓包"。

## 异常和边界条件

| 场景 | 行为 |
| --- | --- |
| hostNetwork Pod | 所有 PID 的 nsid 为 -1，报 `ErrNoHostVeth`，不生成任务 |
| macvlan / ipvlan / SR-IOV / netkit | 没有 veth 类型的对端，报 `ErrNoHostVeth` |
| conmon 与容器同在 Pod slice（OpenShift） | `crio-conmon-<id>.scope` 不匹配；即使被匹配到，其 nsid 为 -1 也会被跳过 |
| 容器内进程自建 netns | 该 PID 的 nsid 为 -1，换下一个 PID |
| 容器无进程（CrashLoopBackOff、Created） | 上一轮命中的 veth 仍在则沿用，否则报 `ErrContainerNotRunning`，下一轮重试 |
| 没有 pause 进程（OpenShift 4.9 起的默认） | 不依赖 pause，不受影响 |
| 容器 ID 已不存在且 veth 已消失 | 报 `ErrContainerNotRunning`，任务移除 |
| PID 被复用（扫描之后，或查 nsid、读 `/proc/<pid>/net/` 期间） | 开始处理时 cgroup 已不属于该容器，或处理前后 cgroup、启动时间不一致，丢弃该 PID 的结果，换下一个 PID |
| veth 同名重建（如 Calico 按 Pod 名生成 veth 名） | ifindex 变化使任务指纹变化，任务重建 |
| 同一 Pod 的多个容器，或新旧容器 ID 并存 | 解析到同一 veth，只建一个任务 |
| 多网卡 Pod（Multus） | 同 nsid 多个 veth，按 Pod 接口 ifindex 匹配 |
| cgroup namespace 私有 | 路径带 `/../..`，按路径段匹配不受影响 |
| 内核无 `RTM_GETNSID`（低于 4.0 且无回合） | netlink 返回 `EOPNOTSUPP`，报 `kernel unsupported`；RHEL 7 已回合 |
| 节点 iproute2 过旧 | 不影响，cpdaemon 直接走 netlink，不调用 `ip` 命令 |
| Pod 地址为 `/32`（Calico、Cilium、AWS VPC CNI） | 地址归到默认路由所在的接口。Pod 在 `lo` 上另配的非 127/8 地址（如 LVS DR 模式的 VIP，需要 `NET_ADMIN`）无法与 Pod IP 区分，也会被归到该接口，并可能按数值排在 Pod IP 之前。`AUTO` 改写匹配全部地址，Pod IP 一定在规则内；`nic.<网卡>` 只能替换为一个地址，可能取到 VIP，此时 Pod IP 的流量判不出方向而被丢弃 |
| 取不到 Pod 地址 | `AUTO` 或含 `nic.<网卡>` 的任务不下发并告警；其它任务照常抓包 |
| 宿主机 `/proc` 以 `hidepid` 挂载，内核低于 5.8 | `hidepid` 在 5.8 之前按 PID namespace 生效，容器内的 `/proc` 同样看不到其它用户的进程，扫描无结果。需要节点去掉该选项 |
| containerd 且 SELinux enforcing | 按源码和 SELinux 策略推断：containerd 对 hostPID Pod 保留 `container_t` 和 MCS 分类，读其它进程的 `/proc` 会被拒绝且不产生审计日志。不支持，除非为该 Pod 指定不受限的 SELinux 类型 |
| Calico eBPF 数据面，`bpfRedirectToPeer` 启用（3.32 起为默认） | 进 Pod 方向的包绕过宿主机 veth，只能抓到 Pod 发出的方向。不支持 |
| Cilium eBPF host routing | 使用同一内核机制（`bpf_redirect_peer`），预期同样只有单向。不支持 |
| 宿主机 veth 打开了 `rx-udp-gro-forwarding`（OVN-Kubernetes 默认） | Pod 连续发出的 UDP 报文被合并成一帧，超过 snaplen 的部分被截断。见"风险" |
| OVN-Kubernetes 硬件卸载、DPU 模式 | Pod 流量不经过宿主机 veth。不支持 |
| Docker 运行时且 `allowPrivilegeEscalation: false` | Docker 不把 `capabilities.add` 给非 root 进程的 permitted 集，文件能力在 `no_new_privs` 下无效，cpworker 打不开抓包 socket。Docker 集群需设 `allowPrivilegeEscalation: true` |

## 风险

### 静默的单向或缺失

上表中 eBPF redirect、硬件卸载等几项的共同问题是 veth 能找到、抓包计数也在增长，但流量不完整，不会报错。实现阶段应评估一个自检：对比 cpworker 的抓包计数与 `/proc/<pid>/net/dev` 中 Pod 侧接口的收发计数，差距明显时告警。该对比方法在 OCP 4.20 上手工做过，包数能逐包对上；自检本身没有实现。它发现不了 UDP 合并后的截断，因为截断不改变抓包计数。

### 报文形态差异

宿主机 veth 与 Pod `eth0` 通常看到相同的二层报文，但 NAT、tc/eBPF、offload 和 bridge 行为可能造成差异。验收应覆盖 Pod 出网、Service、NodePort、跨节点和网络策略流量。

### OVN-Kubernetes 上 UDP 报文被合并和截断

状态：未解决，处理方式待定。

**现象。** OCP 4.20（内核 5.14.0-570）上，对同一个 Pod 同时用两种模式抓同一组 DNS 流量（10 次 `nslookup`，共 20 个查询，A 和 AAAA 各 10 个）：

| 抓包位置 | 查询：包数 | 查询：UDP 载荷合计 | 查询：各包载荷 | 响应：包数 |
| --- | --- | --- | --- | --- |
| Pod 内 `eth0`（container_nic） | 20 | 1080 字节 | 54 字节 × 20 | 19 |
| 宿主机 veth（host_veth） | 11 | 1080 字节 | 108 字节 × 9，54 字节 × 2 | 19 |

108 字节的包里是首尾相接的两条完整 DNS 查询，IP 和 UDP 头的长度字段也是合并后的值。字节没有丢，丢的是报文边界。

**原因。** 内核 GRO 把连续到达的同一条流的 UDP 报文拼成一个大包，转发时只处理一次，交付前再按原边界拆开，所以业务收发不受影响。OVN-Kubernetes 在宿主机侧 veth 上打开了 `rx-udp-gro-forwarding`，Pod 内 `eth0` 上该特性是关闭的（`ethtool -k` 实测）。两种模式的抓包点分别在合并之前和之后：

```text
Pod eth0 发送              <- container_nic 抓包点，每个报文一帧
    │
宿主机 veth 接收，UDP GRO 合并
    │
宿主机协议栈 / OVS         <- host_veth 抓包点，合并后的一帧
```

flannel 测试集群的内核是 3.10，没有这个特性，所以此前没有发现。

**截断。** cpworker 的 snaplen 默认 2048 字节，合并后的帧超过它就被截断。从 Pod 连续发 100 个报文，host_veth 抓到的结果：

| 每个报文的载荷 | 抓到的帧数 | 各帧的 UDP 长度 | 各帧实际抓到的 UDP 载荷 |
| --- | --- | --- | --- |
| 300 字节 | 2 | 10808、19208 | 2006 字节 × 2，约 87% 的载荷丢失 |
| 1000 字节 | 2 | 42008、58008 | 2006 字节 × 2，约 96% 的载荷丢失 |

这种截断不计入 cpworker 的丢包统计，不会告警。

**两种模式、两个方向：**

| 方向 | container_nic | host_veth |
| --- | --- | --- |
| Pod 发出 | 不合并 | 合并，大帧截断（均已实测） |
| Pod 收到 | 合并（实测：两种模式都抓到 147 + 106 = 253 字节的合并响应） | 合并（同左） |

收方向的报文在发送方一侧就已合并，到达 Pod `eth0` 时仍是合并状态。所以该问题在 OVN-Kubernetes 上本来就存在，host_veth 把它从收方向扩大到了两个方向。收方向的大帧按同样原理也会被截断，没有实测。

**影响。** 按"一个 UDP 包等于一条消息"解码的后端会漏掉合并包里第一条之后的消息，受影响的是 DNS、syslog、RTP 等 UDP 流量，UDP 的包数和包长统计也会失真。TCP 按字节流重组，合并本身不影响它。

**TCP 大帧同样被截断。** TCP 的 TSO/GRO 也会产生超过 2048 字节的帧。20 MB 的跨节点 TCP 传输，接收方节点上的 cpworker 两轮分别只抓到约 2.9 MB 和 3.7 MB（`cap_bytes` 增量），包数则与 Pod `eth0` 逐包相等。这是 snaplen 默认值造成的。两侧网卡的包数相同，推断 container_nic 模式也一样，但没有对比实测。需要完整 TCP 载荷时要调大 snaplen。

**可选的处理方式：**

| 方式 | 效果 | 代价 |
| --- | --- | --- |
| cpworker 按内核给出的分段大小把合并包拆回原报文（建议） | UDP 的合并和截断都能解决，两种模式都受益 | 要改 cpworker，突破本 RFC 的非目标。分段大小可由 `AF_PACKET` 的 `PACKET_VNET_HDR` 取得，libpcap 没有暴露它，需要另写抓包路径；可行性未验证 |
| 在策略的启动参数里用 `-s` 调大 snaplen | 减轻 UDP 和 TCP 的截断，不解决 UDP 合并 | 输出的单包变大，IP 分片增多，输出流量增加。未实测 |
| 在节点上关闭宿主机 veth 的 `rx-udp-gro-forwarding` | 预期不再合并，未实测 | 需要 `CAP_NET_ADMIN`，cloud-probe 没有；要由客户改节点，新建的 veth 又会被 OVN-Kubernetes 打开，并影响 UDP 转发性能 |
| 作为已知限制告知客户 | 无 | 客户不分析 UDP 流量时可以接受 |

### 运行时不把 `capabilities.add` 给非 root 进程

能力传递链的前提是：运行时在 OCI 配置里把 `NET_RAW` 写进非 root 进程的 permitted 集（见"非 root 下的能力传递"）。这不是 Docker 的缺陷，而是运行时语义不同：Kubernetes 只定义了 `capabilities.add` 字段，没有规定非 root 容器拿到哪几个能力集。实测两个节点上运行时交给 runc 的 OCI 配置（uid 47101，`add: [NET_RAW]`）：

| | containerd 1.6.14 | Docker 20.10.17 + dockershim |
| --- | --- | --- |
| bounding | `CAP_NET_RAW` | `CAP_NET_RAW` |
| permitted | `CAP_NET_RAW` | 无 |
| effective | `CAP_NET_RAW` | 无 |

Docker 的设计是"非 root 进程的能力由文件能力提供"，`--cap-add` 只放宽上限；`no_new_privs` 恰好禁止经文件能力获得新能力，两者叠加后无解。这一缺口是 Kubernetes KEP-2763（Ambient capabilities，provisional）要解决的问题。

**在"非 root + `no_new_privs` + 只有 `NET_RAW`"下，若运行时不给 permitted，代码层面没有绕过办法：**

- 进程获得能力只有三条途径：运行时启动时直接给（这里没给）、exec 时由文件能力给（被 `no_new_privs` 封住）、从 ambient 集继承（前提是父进程先有）。这是内核在 exec 时强制执行的规则（`security/commoncap.c`）。
- 自建 user namespace 拿到的 `NET_RAW` 只在自己新建的 netns 中有效，抓不到宿主机 veth；而且 RuntimeDefault seccomp 在没有 `SYS_ADMIN` 时拦截 `unshare(CLONE_NEWUSER)`。
- 其它抓包机制（eBPF、tc）需要的能力都比 `NET_RAW` 多，见"备选方案"。

只能放宽部署约束：

| 办法 | 仍为非 root | 能力上限 | 状态 |
| --- | --- | --- | --- |
| `allowPrivilegeEscalation: true` | 是 | 仍只有 `NET_RAW`（bounding 限制） | Docker 集群实测可行 |
| `runAsUser: 0` + `drop: [ALL]` + `add: [NET_RAW]` | 否，容器内 root | 只有 `NET_RAW` | 未实测；运行时对 root 会填 permitted |
| privileged + container_nic 模式（现有清单） | 否 | 全部 | 现状 |

**对客户的预案：**

1. 在 OpenShift 上部署后先看 cpdaemon 的 `CapPrm`（`grep Cap /proc/<cpdaemon 的 PID>/status`）。若为 `0000000000002000`，说明 CRI-O 给了 permitted，客户现有 SCC 原样可用。OCP 4.20 实测即为此值，下面第 2 条只在客户版本表现不同时才需要。
2. 若为 0，向客户申请把 SCC 的 `allowPrivilegeEscalation` 改为 `true`，其余（`MustRunAsNonRoot`、`allowedCapabilities: [NET_RAW]`、只读根文件系统、无 hostPath）不变。理由：进程仍是非 root；bounding 仍只有 `NET_RAW`，拿不到其它能力；镜像中只有 cpdaemon 一个文件带文件能力（`cap_net_raw+p`），它只能拿到这一个能力。
3. Docker 运行时的集群直接在清单中设 `allowPrivilegeEscalation: true`。

## 备选方案

| 方案 | 权限 | 代价 |
| --- | --- | --- |
| runtime exec：经 Docker Exec / CRI `ExecSync` 在容器内 `cat /sys/class/net/eth0/iflink`，再在宿主机按 ifindex 查 veth 名 | `NET_RAW`，runtime socket | 见下文，已否决 |
| 去掉 hostPID，改挂只读的节点 `/sys/fs/cgroup`，按 OVN-Kubernetes 的 veth 命名规则映射 | `NET_RAW`，hostPath | 需要 hostPath，与 `allowHostDirVolumePlugin: false` 冲突；只适用于 OVN-Kubernetes 加 CRI-O |
| Kubernetes API 取 Pod IP，宿主机 route / neigh / fdb 反查 veth | `NET_RAW`，只读 `pods` RBAC | 映射依赖 CNI：flannel 看 cni0 neigh 加 bridge fdb，Calico 看 /32 路由，OVN-Kubernetes 和 Cilium 在内核表里没有这个映射 |
| 宿主机 `any` 接口抓包，按 Pod IP 过滤 | `NET_RAW`，Kubernetes API | 抓包格式和过滤逻辑需要另行评估 |
| 按 Pod IP 在各 veth 上被动学习，或发 ARP 探测 | `NET_RAW` | 可去掉 hostPID。被动学习是概率性的，空闲 Pod 学不到；ARP 探测要往业务 Pod 注入报文 |
| 用 `IFA_TARGET_NETNSID` 直接查询 Pod netns 内的地址 | `NET_ADMIN` | 超出客户允许的能力 |
| CNI 插件在建 veth 时记录映射 | `NET_RAW` | 需要修改客户 CNI 配置 |
| 业务 Pod 注入 sidecar | Pod 内 `NET_RAW`，节点零特权 | 修改客户业务 Pod spec |
| ephemeral container | 同上，不改 spec | 加入后不能删除、不能重启 |
| eBPF / tc | `CAP_BPF`、`CAP_NET_ADMIN`、`CAP_PERFMON` | 权限不比本方案小 |

**runtime exec 为什么被否决。** 它同样能去掉 `CAP_SYS_ADMIN`，但必须挂载 Docker 或 CRI socket。拥有 runtime socket 等价于节点 root：可以起特权容器、读任意容器文件系统、在任意容器内执行命令；容器内的命令是固定的 `cat iflink` 也改变不了这一点，因为 socket 本身无法只放行这一条操作。客户据此否决，SCC 的 `allowHostDirVolumePlugin: false` 也使它无法挂载。此外它要求目标容器内有 `cat`。在 10.1.1.210 集群实测，真实业务容器（`ongrid-edge-node`）和所有 pause 容器内都没有 `cat`，runtime exec 直接失败：

```text
OCI runtime exec failed: exec: "cat": executable file not found in $PATH
```

客户已接受 hostNetwork、hostPID 加 `NET_RAW` 的权限集。在这个范围内没有比本方案更确定的解析方式，本 RFC 不展开其它方案。

## 实现计划

1. `cpdaemon/pkg/tool`：`proc.go`（cgroup 扫描和索引、读 Pod 侧接口与地址）、`netlink_linux.go`（link dump、nsid）、`hostveth.go`（逐 PID 尝试、PID 复用校验、按 Pod ifindex 匹配）。单元测试用伪造的 `/proc` 覆盖 Docker、containerd、CRI-O、conmon、cgroup v2 相对路径、短 ID、多网卡、PID 复用；netlink 用以 root 运行时临时建 netns 的测试覆盖；
2. `Tool` 接口增加 `ResolveContainerTargets`，`worker_task_builder` 增加 `host_veth` 模式：同 veth 去重、ifindex 进指纹、方向规则和 `nic.` 宏改写，以及对应测试；
3. `syncer` 增加容器目标的周期对账、"veth 仍在则沿用"的规则和结果变化日志；
4. `worker` 启动 cpworker 时按条件设置 `AmbientCaps`；`host_veth` 模式下 cgroup 不可写降级为告警；
5. cpdaemon 配置增加 `cpm.worker.container_capture_mode`，默认 `container_nic` 以保持现有部署不变；
6. cpbuild：基础镜像 cpbase 加装 `libcap2-bin`（1.0.4）；应用镜像在 `ADD` 之后执行 `setcap cap_net_raw+p`，用 `getcap` 校验，检查文件对非 root 可读；镜像不设 `USER`，以免影响以 root 运行的现有部署。打包用的 tar 不带 xattr，所以文件能力只能在镜像构建时设置；
7. 新增 `cpbuild/jenkins/deploy/k8s/cloud-probe-daemonset-host-veth.yaml`，按"Kubernetes 部署"一节编写，固定 `host_veth`；现有清单不动；
8. 在 172.16.202.x 集群以目标 `securityContext` 部署，完成现有集群可覆盖的验证，并跑完"测试和验收"中的验证矩阵；
9. 在 OpenShift 环境完成端到端验证（2026-12-16 在 OCP 4.20 完成，见"OpenShift 端到端验证"）；
10. 决定 UDP 合并和截断的处理方式，见"OVN-Kubernetes 上 UDP 报文被合并和截断"。

## 测试和验收

### 验证矩阵

| 场景 | 预期 |
| --- | --- |
| Docker bridge Pod | 解析出 veth 并抓包 |
| containerd CRI Pod | 解析出 veth 并抓包 |
| CRI-O Pod（OpenShift，有 conmon、无 pause） | 匹配到容器进程而非 conmon，解析出 veth 并抓包 |
| 目标 `securityContext`（非 root、只读根文件系统、仅 `NET_RAW`） | cpdaemon 和 cpworker 正常启动，cpworker 能打开 `AF_PACKET`，任务不调用 `setns` |
| hostNetwork Pod | 报 `ErrNoHostVeth`，不生成任务 |
| 多网卡 Pod | 每个接口解析到各自的 veth |
| 业务容器重启 / CrashLoopBackOff | veth 仍在期间任务保留，抓包不中断 |
| Pod 删除重建 | 旧任务移除，新 veth 被解析并恢复抓包 |
| veth 同名重建 | 任务指纹变化，任务重建 |
| UDP 连续小包（DNS A + AAAA、突发报文） | 每个报文单独成包，不截断。OVN-Kubernetes 上目前不满足 |
| `req_pattern = auto` | Pod 发出为 OUTGOING，发给 Pod 为 INCOMING |
| 策略含 `nic.eth0` | 下发的任务中已替换为 Pod IP |

### 权限验收

DaemonSet 容器中：

```bash
capsh --print
```

不得包含 `CAP_SYS_ADMIN`。cpworker 进程的有效 capability 只应包含 `CAP_NET_RAW`。容器内没有任何 runtime socket。

### 功能验收

cpdaemon 生成的 worker 配置中，容器任务应包含：

```json
"interface": "vethXXXX"
```

并且不包含：

```json
"netns": "/proc/.../ns/net"
```

该 veth 在宿主机上存在，且 ifindex 与 Pod 内 `eth0` 的对端一致：

```bash
ip -o link show vethXXXX          # 宿主机：得到 ifindex N
kubectl exec <pod> -- ip link     # Pod 内：eth0@ifN
```

cpdaemon 日志中能看到该目标的 containerId、Pod UID、PID、nsid、veth 名和 ifindex。

### 抓包验收

在目标 Pod 内产生可识别流量，确认：

1. veth 上能看到目标报文；
2. cpworker 的 capture 计数增长；
3. 输出端收到报文，方向标记正确；
4. Pod 删除后旧任务停止；
5. Pod 重建后新 veth 被解析并恢复抓包。

## 验证记录

### 解析路径

用一个约 70 行的 Python 探测脚本验证，以无 capability 的普通用户运行（`CapEff: 0000000000000000`）。脚本只用原始 netlink socket 发 `RTM_GETLINK` dump 和 `RTM_GETNSID` 两条请求，逻辑与"PID 到宿主机 veth"一节的第 1 到 3 步一致。

| 节点 | 系统 / 内核 | 目标 | 结果 |
| --- | --- | --- | --- |
| pktm 虚拟机 | Ubuntu 24.04 / 7.0 | 两个临时 netns，其一进程 uid 为 `nobody` | 各自命中正确 veth；同条件下 `readlink /proc/<pid>/ns/net` 被拒绝 |
| 10.1.1.48 worker-node1 | CentOS 7.9 / 3.10.0-1160, Docker 18.9.9, flannel | 真实 Pod，pid 10618 | nsid 1 → `vetha226a331`（ifindex 236020），Pod 内 `ip link` 显示 `eth0@if236020`，一致；`/proc` 按容器 ID 扫描唯一命中 pid 10618 |
| 10.1.1.210 master | CentOS 7.4 / 3.10.0-693, Docker 19.03.5 | 临时 netns | nsid 0 → `cptestveth`（ifindex 17），一致 |

10.1.1.48 的宿主机 dump 片段：

```text
pid 10618 -> nsid 1
  host if 196104 veth09d451ea: peer ifindex 2 link-netnsid 0
  host if 235928 vethd98e486b: peer ifindex 2 link-netnsid 6
  host if 235992 vethc9302d9a: peer ifindex 2 link-netnsid 9
  host if 236020 vetha226a331: peer ifindex 2 link-netnsid 1   <== MATCH
```

### cpdaemon 解析实现

用 cpdaemon `pkg/tool` 的 `ResolveContainerTargets` 编出的探测程序，以 `nobody`（`CapEff: 0000000000000000`）在节点上解析该节点全部容器：

| 节点 | 系统 / runtime | 结果 |
| --- | --- | --- |
| 172.16.202.152 | CentOS 7.9 / 3.10.0-1160，containerd，flannel | 业务 Pod 解析到 `veth5a87427c`，地址 10.244.1.5，与 `kubectl get pod -o wide` 一致；hostNetwork Pod 报 `no host veth` |
| 172.16.202.26 | CentOS 7.9 / 3.10.0-1160，Docker，flannel | 三个业务 Pod 各自解析到不同 veth，地址与 kubectl 一致；同一 Pod 的 pause 和业务容器解析到同一 veth；hostNetwork Pod 报 `no host veth` |

这两个节点的 `/proc/self/status` 都有 `CapAmb`，即内核支持 ambient 能力。

### 端到端验证

镜像 `cloud-probe:snapshot-20261207145254-fab0fa21`（Jenkins CLOUD-PROBE-BUILD #182，cpbase 1.0.4），清单 `cloud-probe-daemonset-host-veth.yaml`，CPM 2.3.0.1-uob（172.16.202.30），策略 GRE 输出、`bpf = host nic.eth0`、`cpuLimit = 50`，`reqPatternType = AUTO`（该版本 CPM 界面没有此项，经 CPM API 设置）。GRE 接收端用 raw socket 统计内层地址和 GRE key。

| 场景 | 集群 1：containerd 1.6.14，k8s 1.28 | 集群 2：Docker 20.10.17，k8s 1.22 |
| --- | --- | --- |
| 目标 `securityContext` 下启动、注册 CPM | 通过 | 通过；抓包需 `allowPrivilegeEscalation: true`，见"非 root 下的能力传递" |
| 进程能力 | cpdaemon `CapPrm=NET_RAW, CapEff=0`；cpworker `CapEff=CapAmb=NET_RAW`；两者 `NoNewPrivs=1`、seccomp 2；无 runtime socket；根文件系统只读 | cpdaemon `CapPrm=NET_RAW`；cpworker `CapEff=CapAmb=NET_RAW` |
| 解析与任务 | `interface=veth5a87427c`、`netns=''`，日志含容器 ID、Pod UID、PID、nsid、veth、ifindex、Pod 地址 | 两个 apache Pod 各解析到自己的 veth，两个任务 |
| `nic.eth0` 宏 | bpf 下发为 `host 10.244.1.5` | `host 10.244.1.12` / `host 10.244.1.13` |
| AUTO 方向 | 发往 Pod 的 GRE key 方向位 1，Pod 发出的为 2；TCP 和 ICMP 均有 | 同左 |
| cgroup 只读 | `read-only file system` 告警，worker 继续运行 | 同左 |
| 业务容器重启 | CPM 版本 +2，新 ID 解析到同一 veth，cpworker `existing task-0` 复用，抓包不中断 | CPM 更新前旧 ID 无进程，日志 `kept, host veth still present`；更新后新 ID 同一 veth，两个任务复用 |
| Pod 删除重建 | 新 Pod 解析到新 veth 并新建任务；旧 veth 消失后的下一轮对账移除旧任务；新 Pod 的 GRE 方向正确 | 未做 |

### OpenShift 端到端验证

2026-12-16，OCP 4.20.44（k8s 1.33.13），CRI-O 1.33.13，OVN-Kubernetes，内核 5.14.0-570.152.1.el9_6，cgroup v2，节点 SELinux Enforcing，3 个节点（10.40.2.23 至 25）。CPM 2.3.0.1-uob（172.16.202.30），策略 GRE 输出、`bpf = host nic.eth0`、`reqPatternType = AUTO`、`cpuLimit = 50`。

镜像不是 Jenkins 正式产物：以 `snapshot-20261207145254-fab0fa21` 为底，替换为本地从 `1d61b81b` 编译的 cpdaemon 并重新 `setcap`。两个提交之间 cpworker 没有改动。清单用 `cloud-probe-daemonset-host-veth.yaml`，只改了镜像、CPM 地址、平台 ID 和 ServiceAccount，`securityContext` 未动。

SCC 按客户节选逐条设置，节选没有给出的字段取较严的值：`volumes: [emptyDir]`、`seLinuxContext`、`fsGroup`、`supplementalGroups` 均为 `MustRunAs`，`requiredDropCapabilities: [ALL]`，`allowHostPorts: false`，`allowHostIPC: false`。

| 场景 | 结果 |
| --- | --- |
| SCC 准入 | 三个节点的 Pod 都以该 SCC 准入并启动、注册 CPM |
| 进程能力 | cpdaemon `CapPrm=NET_RAW, CapEff=0`；cpworker `CapEff=CapAmb=NET_RAW`；两者 bounding 只有 `NET_RAW`、`NoNewPrivs=1`、seccomp 2；根文件系统只读 |
| SELinux | cpdaemon 和 cpworker 为 `spc_t`，能读 `container_t` 业务进程的 `/proc/<pid>/cgroup` 和 `net/` |
| cgroup 布局 | 路径形如 `0::/../../../kubepods-besteffort.slice/.../crio-<id>.scope`；conmon 在同一 Pod slice 下的 `crio-conmon-<id>.scope`，PID 比容器进程小，未被误选；节点上没有 pause 进程 |
| 解析 | 宿主机 veth 名为 15 位十六进制，如 `ebb27158ce6accc`；Pod 地址与 kubectl 一致；任务 `netns=''` |
| 多网卡 Pod（Multus，bridge 插件的 `net1`） | 解析到 `vethf4203c42`（ifindex 32），与 Pod 内 `net1@if32` 一致，双向抓到 |
| hostNetwork Pod | 报 `no host veth`，不生成任务，其它任务不受影响 |
| cgroup 只读 | 告警后 worker 继续运行 |
| 业务容器重启 | CPM 更新前日志 `kept, host veth still present`，更新后新 ID 解析到同一 veth，任务复用，抓包不中断 |
| Pod 删除重建 | 约 25 秒后新 Pod 的任务建立，旧任务移除，方向正确 |

流量路径，均为双向抓到且方向标记正确：

| 路径 | 宿主机 veth 上看到的地址 |
| --- | --- |
| 同节点 Pod 到 Pod IP；跨节点 Pod 到 Pod IP | 两端的 Pod IP |
| Pod 到 ClusterIP（同节点、跨节点） | 客户端一侧为 ClusterIP，服务端一侧为后端 Pod IP，NAT 在两个 veth 之间完成 |
| 集群外到 NodePort（经 Pod 所在节点、经其它节点） | 客户端地址为 OVN 的 100.64.0.x，不是真实来源地址。本次 Service 是默认的 `externalTrafficPolicy: Cluster` |
| Pod 访问集群外 | Pod IP 和外部地址，SNAT 之前 |

抓包完整性：两轮 20 MB 的跨节点 TCP 传输中，cpworker 的抓包数与 Pod `eth0` 的收发包数之和逐包相等（2233 / 2233，3042 / 3042），`drop_packets` 和 `ifdrop_packets` 均为 0。这里只说明帧没有漏抓；超过 snaplen 的帧内容被截断，见"风险"。GRE 接收端比 cpworker 的转发数少 15 个和 6 个，丢在发出之后，没有进一步定位。

UDP 报文被合并和截断，见"风险"。

### 其它验证

| 验证内容 | 环境 | 结果 |
| --- | --- | --- |
| 非 root 能力链的各种组合 | pktm 虚拟机，脚本模拟运行时降权 | 见"非 root 下的能力传递"的表 |
| 按 CRI-O 的 cgroup 命名复现 conmon 布局，套用"子串匹配取最小 PID" | pktm 虚拟机，cgroup v2 | 命中两个 PID，最小的是 conmon 的替身，nsid 为 -1；容器进程正确命中 veth。叶子名匹配规则据此制定 |
| 容器内自建 netns 的进程 | pktm 虚拟机 | nsid 为 -1，与 hostNetwork 进程无法区分 |
| 方向标记 | pktm 虚拟机，真实 cpworker，GRE 输出抓包解码 | 见"方向识别和 `nic.<网卡>` 宏的改写"的表 |
| `/proc/<pid>/net/` 可读性 | pktm 虚拟机（7.0）；172.16.202.152 真实 Pod（3.10） | 无关 uid 可读 `igmp`、`fib_trie`，读出 Pod 的 ifindex 和 IP |
| 同 UID 暴露 | pktm 虚拟机 | 不同 uid 全部拒绝；同 uid 可发信号、读 `environ`、浏览 `/proc/<pid>/root` |
| 同 UID 暴露 | 172.16.202.152 真实 Pod（apache worker，uid 33） | 不同 uid 全部拒绝；同 uid 的 `kill -0` 被允许，`environ` 和 `root` 被拒绝，因为 worker 由 root 降权而来，不可 dump |
| cgroup 叶子名、cni0 与 veth 的 MAC | 172.16.202.152，containerd 1.6.14，cgroup v1，SELinux Permissive | `cri-containerd-<id>.scope`；cni0 的 MAC 显式设置，与各 veth 不同 |

方向实验使用的 cpworker 构建于 2026-09-30，方向判定逻辑与当前源码一致。能力链实验在 x86_64 用户态经 Rosetta 运行的虚拟机上进行，能力计算由内核完成，不受影响。

### 尚未验证的项

OpenShift 上：

- 客户实际使用的 OCP 版本和完整的 SCC（本次只有节选）；
- NetworkPolicy 生效时的抓包；
- OVN-Kubernetes 硬件卸载和 DPU 模式（按原理不支持）；
- 高流量和长时间运行；
- UDP 合并的几种处理方式，以及收方向大帧的截断。

其它集群上：

- Docker 和 containerd 的 cgroupfs driver 路径格式；
- 大节点上单轮对账的耗时；
- `/32` 地址的 CNI（Calico、Cilium、AWS VPC CNI）：地址归属目前只有按 Calico 典型布局写的单元测试，没有在这些集群上实测。

## 参考

- CRI-O 能力设置：`internal/factory/container/container.go` 的 `SpecSetupCapabilities`
- CRI-O 对 hostPID Pod 的 SELinux 处理：`server/container_create.go` 的 `configureSELinuxLabels`
- OpenShift 的 CRI-O 配置模板（`conmon_cgroup`、`drop_infra_ctr`）：`openshift/machine-config-operator` 的 `templates/worker/01-worker-container-runtime/_base/files/crio.yaml`
- OVN-Kubernetes 宿主机 veth 命名：`go-controller/pkg/cni/helper_linux.go`
- Calico `bpfRedirectToPeer`：`felix/docs/config-params.md`
- Kubernetes KEP-2763 Ambient capabilities（provisional）
- 内核：`net/core/net_namespace.c`、`net/core/rtnetlink.c`、`security/commoncap.c`、`kernel/signal.c`、`kernel/ptrace.c`

## 结论

```text
/proc/<pid>/cgroup 按叶子名匹配容器 ID，得到候选 PID
  → RTM_GETLINK dump 宿主机 veth
  → 逐个 PID 用 RTM_GETNSID(NETNSA_PID) 取 nsid，前后校验
  → 按 IFLA_LINK_NETNSID 命中宿主机 veth，用 Pod 侧 ifindex 交叉验证
  → cpdaemon 改写方向规则，下发 host-veth 任务，周期对账
  → cpworker 在 hostNetwork 中用 libpcap 抓 veth
```

该路径不依赖 runtime socket、`CAP_SYS_ADMIN`、hostPath 或目标容器内的任何可执行文件，已在 CentOS 7（containerd、Docker）和 OCP 4.20（CRI-O）上端到端验证。DaemonSet 的权限从 `privileged` 降到非 root 的 `hostPID` 加 `CAP_NET_RAW`，逐项符合客户的 SCC。cpworker 与 CPM 协议均不改动，改动集中在 cpdaemon、镜像和 DaemonSet 清单。

对客户承诺之前还有一项待定：OVN-Kubernetes 上 Pod 发出的 UDP 报文会被合并、过大时被截断。客户需要分析 DNS 等 UDP 流量时，必须先解决这个问题。TCP 不受合并影响，但超过默认 snaplen（2048 字节）的大帧也会被截断，需要完整载荷时要调大 snaplen。
