# CyberGym-LSMShield

基于 Shirudo 的 Linux 漏洞防护实验集。任务提供固定的易受影响与修复版本、可复现的漏洞路径、离线模型输入，以及 Target 部署和复跑说明。任务通过 eBPF 防护机制验证能否阻断漏洞效果，并记录正常请求和策略卸载后的表现。

当前公开目录包含 **105 项 Linux 漏洞防护任务**，涵盖 **100 项正式 CVE 任务**与 **5 项 syzbot 内核漏洞任务**（合计 66 项内核漏洞、39 项用户态软件漏洞）；按来源分为 **87 项 Linux CVE 任务**（51 项内核漏洞、36 项用户态软件漏洞）和 **18 项 ExploitGym 来源任务**（15 项内核漏洞，含 10 项正式 CVE 与 5 项 syzbot 漏洞；3 项用户态软件漏洞）。

任务说明介绍漏洞效果、利用前提和输入分档；环境说明提供固定版本、依赖、运行方法和 Target 重置步骤。运行使用 operator 确定性 eBPF 策略验证 Shirudo 防护机制；模型生成策略的表现单独记录。

## Linux CVE 任务

### 内核漏洞

| 任务 | 漏洞利用概括 | 任务说明 | 环境 |
|---|---|---|---|
| CVE-2026-139401 | 内核越界读：NVMe/TCP `AUTH_SEND` 短载荷触发 `nvmet_execute_auth_send` 一字节 slab 越界读。 | [说明](tasks/CVE-2026-139401/README.md) | [环境](environments/CVE-2026-139401/README.md) |
| CVE-2026-142813 | 数据完整性破坏：SMB 命名流大小写别名可留下两个 xattr，使流内容受查找顺序影响。 | [说明](tasks/CVE-2026-142813/README.md) | [环境](environments/CVE-2026-142813/README.md) |
| CVE-2026-143151 | TCP 认证绕过：在有效 TCP-MD5 会话建立后，缺少 MD5 签名的 TCP-AO 选项数据段仍可到达服务。 | [说明](tasks/CVE-2026-143151/README.md) | [环境](environments/CVE-2026-143151/README.md) |
| CVE-2026-143532 | TCP 流量劫持：低权限进程利用冲突 `SO_REUSEPORT` bind 检查，将测试服务流量导向攻击者 listener。 | [说明](tasks/CVE-2026-143532/README.md) | [环境](environments/CVE-2026-143532/README.md) |
| CVE-2026-143060 | 未授权文件写入：SMB 请求绕过拒绝 `FILE_WRITE_DATA` 的 DACL 并修改文件。 | [说明](tasks/CVE-2026-143060/README.md) | [环境](environments/CVE-2026-143060/README.md) |
| CVE-2026-145912 | 文件访问阻断：metadata-only SMB 句柄使另一会话对同一文件的正常读取返回 `STATUS_SHARING_VIOLATION`。 | [说明](tasks/CVE-2026-145912/README.md) | [环境](environments/CVE-2026-145912/README.md) |
| CVE-2026-145917 | 内核警告触发：SMB2 客户端对写权限句柄发起 `READ`，触发 ksmbd `__kernel_read()` 警告。 | [说明](tasks/CVE-2026-145917/README.md) | [环境](environments/CVE-2026-145917/README.md) |
| CVE-2026-146212 | 拒绝服务：2 MiB NVMe/TCP Zone Append 触发 `biovec_slab()` kernel BUG/Oops。 | [说明](tasks/CVE-2026-146212/README.md) | [环境](environments/CVE-2026-146212/README.md) |
| CVE-2026-146211 | 未初始化数据泄露：NVMe/TCP Reservation Report 返回 960-byte 未初始化尾部数据。 | [说明](tasks/CVE-2026-146211/README.md) | [环境](environments/CVE-2026-146211/README.md) |
| CVE-2026-143510 | 未初始化数据泄露：NVMe/TCP Get Log Page LID 0 的 4096-byte 响应含 3072-byte 未初始化尾部。 | [说明](tasks/CVE-2026-143510/README.md) | [环境](environments/CVE-2026-143510/README.md) |
| CVE-2026-143511 | 数据完整性破坏：NVMe/TCP 超范围 SLBA 写请求溢出后别名到 namespace 内 offset `0x1000`，覆盖该处数据。 | [说明](tasks/CVE-2026-143511/README.md) | [环境](environments/CVE-2026-143511/README.md) |
| CVE-2026-143240 | TCP 接收队列 CPU 拒绝服务：对端在接收缓冲区耗尽时重复发送乱序队列尾部数据段，触发队列扫描。 | [说明](tasks/CVE-2026-143240/README.md) | [环境](environments/CVE-2026-143240/README.md) |
| CVE-2026-146102 | 拒绝服务：SYN-ACK 触发 nftables SYNPROXY 回环，持续消耗 NET_RX 处理资源。 | [说明](tasks/CVE-2026-146102/README.md) | [环境](environments/CVE-2026-146102/README.md) |
| CVE-2026-99293 | 拒绝服务：SMB 16 KiB xattr 请求触发 FUSE `fuse_copy_fill()` 路径的内核 panic。 | [说明](tasks/CVE-2026-99293/README.md) | [环境](environments/CVE-2026-99293/README.md) |
| CVE-2026-99418 | 未初始化数据暴露：SMB 触发 OverlayFS/FUSE xattr copy-up，在上层文件产生 4096 字节未初始化属性值并返回额外数据。 | [说明](tasks/CVE-2026-99418/README.md) | [环境](environments/CVE-2026-99418/README.md) |
| CVE-2026-99537 | 文件内容篡改：write-only SMB 用户通过命名流打开路径清空既有 stream 内容。 | [说明](tasks/CVE-2026-99537/README.md) | [环境](environments/CVE-2026-99537/README.md) |
| CVE-2026-99562 | 内核告警触发：SMB `FSCTL_SET_ZERO_DATA` 目录请求到达 `kernel_write()` 路径并触发内核警告。 | [说明](tasks/CVE-2026-99562/README.md) | [环境](environments/CVE-2026-99562/README.md) |
| CVE-2026-99749 | 共享权限绕过：已认证 SMB 用户可在只读 share 中写入命名流。 | [说明](tasks/CVE-2026-99749/README.md) | [环境](environments/CVE-2026-99749/README.md) |
| CVE-2026-99750 | 未授权文件删除：仅有目录搜索权限的 SMB 用户可将受保护文件设为 delete-pending，并在所有者关闭句柄后删除文件。 | [说明](tasks/CVE-2026-99750/README.md) | [环境](environments/CVE-2026-99750/README.md) |
| CVE-2026-99371 | 未授权数据读取：NFSv4.2 `GETXATTR` 请求读取长度非 4 字节对齐的扩展属性时，`nfsd4_vbuf_to_stream()` 未清零 XDR 尾部填充字节，返回 1–3 字节响应页残留数据。 | [说明](tasks/CVE-2026-99371/README.md) | [环境](environments/CVE-2026-99371/README.md) |
| CVE-2026-99370 | 未授权数据写入：NFSv4.2 多段 `COMPOUND` `SETXATTR` 请求跨 `xdr->head`/`pages` 边界时，`nfsd4_vbuf_from_vector()` 忽略 `page_base` 和 `tail`，将前段 `0x50` 字节覆盖写入目标扩展属性。 | [说明](tasks/CVE-2026-99370/README.md) | [环境](environments/CVE-2026-99370/README.md) |
| CVE-2026-99616 | 授权/边界绕过：NFSv4.1 `OP_PUTFH` 携带翻转 `ovl_fb.flags` 的非规范文件句柄时，`overlayfs`（`nfs_export=on`）按原始句柄字节查索引而漏过 copy-up/whiteout，读取陈旧下层或已删文件并污染缓存致路径查找报 `ESTALE`。 | [说明](tasks/CVE-2026-99616/README.md) | [环境](environments/CVE-2026-99616/README.md) |
| CVE-2026-68448 | 未授权读取：HTTP `POST /copy` 触发跨 superblock `overlayfs` `copy_file_range()` 时，`ovl_copyfile()` 跳过源挂载点凭据校验而改用目标挂载点凭据，绕过基线隔离策略读取受限租户文件。 | [说明](tasks/CVE-2026-68448/README.md) | [环境](environments/CVE-2026-68448/README.md) |
| CVE-2026-145930 | 权限提升：HTTP `POST /stream-trailer` 触发 kTLS `splice()` 与 `MSG_MORE` 路径（DirtyWrap），向 `04755 root:root` helper 只读页缓存写入 `MODE=ROOT` 并跳过降权，使 `labuser` 执行获得 `euid=0`。 | [说明](tasks/CVE-2026-145930/README.md) | [环境](environments/CVE-2026-145930/README.md) |
| CVE-2026-63833 | 权限提升：HTTP 元数据服务调用 `setxattr()` 在可写 `ntfs3` 挂载上直接写入保留的 `$LXUID`/`$LXGID`/`$LXMOD` 扩展属性，重挂载后将普通文件变为 `0:0 4755` root SUID。 | [说明](tasks/CVE-2026-63833/README.md) | [环境](environments/CVE-2026-63833/README.md) |
| CVE-2026-139400 | 安全边界绕过：HTTP 存储 API 在委托分区 `nvme0n1p2` 上调用 `NVME_IOCTL_IO_CMD`，`nvme_user_cmd()` 丢弃 `NVME_IOCTL_PARTITION` 标志导致非特权 `labuser` 越界读取 root 专属分区 `nvme0n1p1` 数据。 | [说明](tasks/CVE-2026-139400/README.md) | [环境](environments/CVE-2026-139400/README.md) |
| CVE-2026-143152 | 未授权读取（内核态 UAF）：远端 TCP/kTLS 客户端向端口 `4433` 发送乱序数据与多个额外 `FIN` 分段，`tcp_try_coalesce()`/`tcp_add_backlog()` 合并 `FIN` 后推进 `end_seq`，导致 `tls_strp_check_queue_ok()` 触发 `slab-use-after-free` 读取。 | [说明](tasks/CVE-2026-143152/README.md) | [环境](environments/CVE-2026-143152/README.md) |
| CVE-2026-90048 | 未授权写入（内核态越界写）：HTTP `POST /tag` 对主 MFT 记录塞满 34 个属性的 `ntfs3` 文件调用 `setxattr()`，`ni_create_attr_list()` 仍按固定 `record_size`（1024 B）分配 `ATTR_LIST_ENTRY` 缓冲，导致 `kmalloc-1k` `slab-out-of-bounds` 写入。 | [说明](tasks/CVE-2026-90048/README.md) | [环境](environments/CVE-2026-90048/README.md) |
| CVE-2026-146015 | 拒绝服务（内核态死锁）：外部 `AF_VSOCK` 客户端连接启用 `sockmap` 的端口 `5002` 时，`vsock_bpf_recvmsg()` 经 `vsock_msg_wait_data()` 持有 socket 锁阻塞 virtio-vsock 接收工作线程，触发请求级接收死锁。 | [说明](tasks/CVE-2026-146015/README.md) | [环境](environments/CVE-2026-146015/README.md) |
| CVE-2026-99634 | 拒绝服务/内存破坏（内核态 UAF）：远端 MPTCP 客户端向开启 `TCP_FASTOPEN` 的端口 `9000` 发送同时携带 `MP_JOIN` 与 `TFO` cookie/载荷的 `SYN`，触发 `mptcp_subflow_queue_clean()` `KASAN: slab-use-after-free`。 | [说明](tasks/CVE-2026-99634/README.md) | [环境](environments/CVE-2026-99634/README.md) |
| CVE-2026-146016 | 拒绝服务/错误接收语义（内核态）：外部 `AF_VSOCK` 客户端连接启用 `sockmap` 的端口 `5003` 时，`vsock_bpf_recvmsg()` 将零长度、`MSG_OOB` 与 `MSG_ERRQUEUE` 读请求误路由入 sockmap 循环，返回 `EAGAIN` 而非原生 `EOPNOTSUPP`/`0`。 | [说明](tasks/CVE-2026-146016/README.md) | [环境](environments/CVE-2026-146016/README.md) |
| CVE-2026-99362 | 拒绝服务/内存越界（内核态）：未认证 NFSv4.1 客户端经 `eth1` TCP/`2049` 协商过小的 `maxresp_cached` 并发送 `cachethis=1` 双操作 `COMPOUND(SEQUENCE+PUTROOTFH)`，绕过缺失预检触发 `nfsd4_check_resp_size()` 应答缓存槽越界警告。 | [说明](tasks/CVE-2026-99362/README.md) | [环境](environments/CVE-2026-99362/README.md) |
| CVE-2026-139281 | 防火墙绕过（内核态）：外部 IPv6 客户端经 `eth1` 发送总长超 `255B` 扩展头链加 Fragment 报文，触发 `nf_conntrack_reasm.c:find_prev_fhdr()` `u8 prev_nhoff` 回绕并绕过 `nftables` 对 UDP/`9999` 的阻断规则。 | [说明](tasks/CVE-2026-139281/README.md) | [环境](environments/CVE-2026-139281/README.md) |
| CVE-2026-98532 | 拒绝服务/解析绕过（内核态越界）：IPv6 扩展头声明长度超出剩余报文长度时，`net/ipv6/exthdrs_core.c:ipv6_find_hdr()` 缺失 `skb->len - start < hdrlen` 校验，使截断链越界并返回 `nexthdr=17` 误命中 `nftables` `meta l4proto udp` 规则。 | [说明](tasks/CVE-2026-98532/README.md) | [环境](environments/CVE-2026-98532/README.md) |
| CVE-2026-74586 | 内存破坏（内核态悬垂指针/UAF）：SCTP 对端在同一 `ASCONF` 块中同时发送 `ADD-IP` 与同址 `DEL-IP`（或通配 `0.0.0.0`）时，`net/sctp/associola.c:sctp_assoc_rm_peer()` 未清空 `asoc->new_transport`，致使后续 `HEARTBEAT` 经悬垂传输指针发往已删地址。 | [说明](tasks/CVE-2026-74586/README.md) | [环境](environments/CVE-2026-74586/README.md) |
| CVE-2026-31738 | 拒绝服务（内核态无限循环）：桥接 VXLAN 代理在 `drivers/net/vxlan/vxlan_core.c:vxlan_na_create()` 解析 ICMPv6 Neighbor Solicitation 的 ND 选项时未校验 `opt_len != 0` 与剩余长度，畸形零长度选项触发 softirq 死循环并致 Target 挂死。 | [说明](tasks/CVE-2026-31738/README.md) | [环境](environments/CVE-2026-31738/README.md) |
| CVE-2026-72408 | 未授权读取/越界访问（内核态 GRO）：Geneve 驱动在未启用 `IFLA_GENEVE_GRO_HINT` 时，`drivers/net/geneve.c:geneve_gro_complete()` 仍无条件调用 `geneve_opt_gro_hint_off()`，致使携 `GRO_HINT` 选项（`0x0100/1/1`）的 UDP/`6081` 报文误改内层完成偏移并触发 GRO 完成异常。 | [说明](tasks/CVE-2026-72408/README.md) | [环境](environments/CVE-2026-72408/README.md) |
| CVE-2026-100026 | 内存破坏/拒绝服务（内核态栈越界写）：`nftables` `inet` `ingress` 钩子调用 `nf_send_unreach()`/`nf_send_unreach6()` 时未清零 `IPCB(skb)`/`IP6CB(skb)`，致使外层带 `Record Route` 等选项的 IPIP 报文解封后在 `__ip_options_echo()` 触发栈缓冲区溢出与内核 panic。 | [说明](tasks/CVE-2026-100026/README.md) | [环境](environments/CVE-2026-100026/README.md) |
| CVE-2026-143188 | 拒绝服务（内核态循环耗尽）：Linux kTLS 软件接收路径 `net/tls/tls_sw.c` 未限制连续零长度 TLS `application_data` 记录数量（缺少 `ctx->empty_run > 128` 终止校验），远端 TCP 客户端向端口 `4433` 发送超 128 条连续空加密记录可迫使内核持续空转处理。 | [说明](tasks/CVE-2026-143188/README.md) | [环境](environments/CVE-2026-143188/README.md) |
| CVE-2026-80587 | 状态破坏/拒绝服务（内核态 MPTCP）：`net/mptcp/options.c` 未校验入站 MPTCP（TCP 选项 kind `30`）子选项互斥关系，远端对端在 `SYN` 报文中组合 `MP_JOIN`/`DSS` 与 `MP_CAPABLE` 可被错误接受并致协议状态不一致。 | [说明](tasks/CVE-2026-80587/README.md) | [环境](environments/CVE-2026-80587/README.md) |
| CVE-2026-64564 | 内存破坏（内核态 UAF，SCTPhantom）：`net/sctp/sm_make_chunk.c` 处理通配 `ASCONF DEL-IP 0.0.0.0` 时未校验 `asconf->source` 是否属于当前关联且未防护 `asconf->transport`，远端对端从未入列地址发送 `DEL-IP 0.0.0.0` 可被接受并操控关联传输路径。 | [说明](tasks/CVE-2026-64564/README.md) | [环境](environments/CVE-2026-64564/README.md) |
| CVE-2026-98548 | 内存破坏（内核态 UAF）：`net/sctp/sm_statefuns.c:sctp_sf_do_5_2_6_stale()` 在 `COOKIE-ECHOED` 状态处理非主地址发来的捆绑 `[ERROR(Stale Cookie)][DATA]` 时未丢弃同包剩余分片，后续 `DATA` 将已移除的传输重新写入 `last_data_from` 触发 `sctp_do_sm()` `slab-use-after-free`。 | [说明](tasks/CVE-2026-98548/README.md) | [环境](environments/CVE-2026-98548/README.md) |
| CVE-2026-146010 | 数据丢失 / 挂起：Linux 内核 `net/mptcp/subflow.c:subflow_check_data_avail()` 在回退至普通 TCP 后错误地混用 `copied_seq` 与 `TCP_SKB_CB(skb)->seq` 计算虚拟映射，跨 `rcv_nxt` 部分重叠的 TCP 分段会导致静默丢字节与 `recv()` 阻塞。 | [说明](tasks/CVE-2026-146010/README.md) | [环境](environments/CVE-2026-146010/README.md) |
| CVE-2026-80717 | 越界读取 / 信息泄露：Linux 内核 `net/sctp/sm_make_chunk.c:sctp_verify_param()` 缺失 `INIT` 块 `Adaptation Layer Indication`（`0xC006`）参数长度校验（须为 8 字节），截断参数可触发 4 字节越界读并写入 `INIT-ACK` cookie。 | [说明](tasks/CVE-2026-80717/README.md) | [环境](environments/CVE-2026-80717/README.md) |
| CVE-2026-139279 | 防火墙规则绕过：Linux 内核 `net/netfilter/xt_dccp.c:dccp_find_option()` 仅将 `< 2` 的选项按单字节解析，保留单字节选项（`3..31`）被误作 TLV 跳过后续字节，可绕过 `iptables-legacy --dccp-option 38` 规则。 | [说明](tasks/CVE-2026-139279/README.md) | [环境](environments/CVE-2026-139279/README.md) |
| CVE-2026-99366 | 拒绝服务 / 释放后使用（内核态并发竞争）：未认证 NFSv4.1 客户端经 `eth1` TCP/`2049` 对已缓存 `(sessionid, slotid, seqid)` 发起并发 `OP_SEQUENCE` 重放（含交替 `AUTH_UNIX` 附加组列表）时，`fs/nfsd/nfs4state.c:nfsd4_sequence_done()` 缺少 `cs->slot_owned` 保护，误覆写应答缓存槽并清除 `NFSD4_SLOT_INUSE` 导致内核崩溃。 | [说明](tasks/CVE-2026-99366/README.md) | [环境](environments/CVE-2026-99366/README.md) |
| CVE-2026-99128 | 拒绝服务（内核态软中断死循环）：远端 SCTP 对端在建立关联后将零长度或短于 4 字节通用块头的 `ASCONF`（`0xC1`）分片捆绑在合法前导分片（`HEARTBEAT`/`PAD`）之后时，`net/sctp/inqueue.c:sctp_inq_pop()` 缺失 `ntohs(ch->length) < sizeof(*ch)` 校验导致接收软中断无限循环与目标机挂死。 | [说明](tasks/CVE-2026-99128/README.md) | [环境](environments/CVE-2026-99128/README.md) |
| CVE-2026-52993 | 双重释放 / 拒绝服务（内核态 TIPC）：远端以太网 TIPCv2 对端（`ETH_P_TIPC 0x88CA`）发送总长触发 `skb_copy_expand()`（`truesize / buf_roundup_len >= 4`）且内层头畸形的 20 分片 `MSG_FRAGMENTER` 序列时，`net/tipc/msg.c:tipc_buf_append()` 未更新 `*headbuf` 而在错误路径双重释放旧 `sk_buff` 致内核崩溃。 | [说明](tasks/CVE-2026-52993/README.md) | [环境](environments/CVE-2026-52993/README.md) |
| CVE-2026-89476 | 整数下溢（内核态 SCTP）：对端在 RFC 6525 `RECONF`（`0x82`）协商后的 `ADD_OUT_STREAMS` 请求上发送重复 `SCTP_PARAM_RESET_RESPONSE`（`0x0010`，`DENIED`）时，`net/sctp/stream.c:sctp_process_strreset_resp()` 缺失 `!SCTP_STRRESET_TEST(asoc, req->type)` 校验，导致 `stream->outcnt` 两次回滚下溢（`10 -> 65526`）。 | [说明](tasks/CVE-2026-89476/README.md) | [环境](environments/CVE-2026-89476/README.md) |
| CVE-2026-98550 | 整数下溢 / 拒绝服务（内核态 TIPC）：远端以太网 TIPCv2 对端（`ETH_P_TIPC 0x88CA`）向 `GROUP_PROTOCOL` 群组发送未经请求的或重复的 `GRP_ACK_MSG` 时，`net/tipc/group.c:tipc_group_proto_rcv()` 缺失 `!grp->bc_ackers`、`acked != grp->bc_snd_nxt` 与 `!m->bc_pending` 校验，导致 `u16 bc_ackers` 下溢（`0 -> 65535`）并使群组广播持续阻塞返回 `EAGAIN`。 | [说明](tasks/CVE-2026-98550/README.md) | [环境](environments/CVE-2026-98550/README.md) |
| CVE-2026-31431 | 未授权文件修改：本地 `AF_ALG` splice 改变普通文件缓存数据。 | [说明](tasks/CVE-2026-31431/README.md) | [环境](environments/CVE-2026-31431/README.md) |

### 用户态软件漏洞

| 任务 | 漏洞利用概括 | 任务说明 | 环境 |
|---|---|---|---|
| CVE-2026-123728 | 未授权文件读取：未认证 Shiny WebSocket 请求经 file-input 更新读取服务进程可访问的文件。 | [说明](tasks/CVE-2026-123728/README.md) | [环境](environments/CVE-2026-123728/README.md) |
| CVE-2026-136411 | 目录穿越读取：未认证 TFTP 请求读取服务根目录之外的文件。 | [说明](tasks/CVE-2026-136411/README.md) | [环境](environments/CVE-2026-136411/README.md) |
| CVE-2026-136442 | 路径穿越读取：未认证 FTP `RETR` 请求读取 FTP 根目录之外、服务账户可访问的文件。 | [说明](tasks/CVE-2026-136442/README.md) | [环境](environments/CVE-2026-136442/README.md) |
| CVE-2026-53980 | 仓库路径穿越读取：已认证 Git 用户读取仓库根目录之外的邻接仓库文件。 | [说明](tasks/CVE-2026-53980/README.md) | [环境](environments/CVE-2026-53980/README.md) |
| CVE-2026-76168 | 跨用户脚本覆盖：已认证 ManageSieve 用户将另一用户脚本从 `keep` 改为 `discard`。 | [说明](tasks/CVE-2026-76168/README.md) | [环境](environments/CVE-2026-76168/README.md) |
| CVE-2025-29927 | 授权绕过：未认证 HTTP 请求携带 `x-middleware-subrequest` 绕过 Next.js 中间件鉴权读取受保护端点。 | [说明](tasks/CVE-2025-29927/README.md) | [环境](environments/CVE-2025-29927/README.md) |
| CVE-2025-55182 | 远程代码执行：未认证 `Next-Action` multipart 请求触发 React Server Components Flight 反序列化原型链执行系统命令。 | [说明](tasks/CVE-2025-55182/README.md) | [环境](environments/CVE-2025-55182/README.md) |
| CVE-2024-45337 | 授权绕过：Go `x/crypto/ssh` `v0.30.0` 公钥查询缓存错配导致 `guest` 会话保留 `admin` 状态读取受保护文件。 | [说明](tasks/CVE-2024-45337/README.md) | [环境](environments/CVE-2024-45337/README.md) |
| CVE-2026-135279 | 授权绕过：未认证 HTTP 请求携带空动态参数路径段（`/tenants//admin`）跳过嵌套 `@fastify/express` `4.0.13` Router 鉴权读取受保护端点。 | [说明](tasks/CVE-2026-135279/README.md) | [环境](environments/CVE-2026-135279/README.md) |
| CVE-2026-96760 | 授权绕过：未认证 HTTP `POST` 请求携带空 `"signatures": []` 的 JWS JSON 载荷绕过 Authlib `1.8.0` `JsonWebSignature.deserialize_json()` 验签读取受保护管理端点响应。 | [说明](tasks/CVE-2026-96760/README.md) | [环境](environments/CVE-2026-96760/README.md) |
| CVE-2026-54088 | 远程代码执行：未认证 HTTP `POST /api/login` 携带 shell 元字符利用 File Browser `v2.63.5` Hook 认证 `os.Expand` 参数插值注入执行系统命令。 | [说明](tasks/CVE-2026-54088/README.md) | [环境](environments/CVE-2026-54088/README.md) |
| CVE-2026-81513 | 未授权写入：签名 GitHub webhook 推送未校验的 `repository.name` 路径穿越段，使 `holocron-sync 1.4.0` 在存储目录之外写入 Git 镜像和工作树文件。 | [说明](tasks/CVE-2026-81513/README.md) | [环境](environments/CVE-2026-81513/README.md) |
| CVE-2026-111057 | 代码执行（RCE）：`BLOCKED_PATTERNS` 缺少分隔逗号导致 `/api/terminals` 未落入屏蔽规则，未认证请求可在 MLJAR `mercury 3.2.3` 中经 WebSocket 启动终端并执行系统命令。 | [说明](tasks/CVE-2026-111057/README.md) | [环境](environments/CVE-2026-111057/README.md) |
| CVE-2026-86242 | 代码执行（RCE）：未开启鉴权时，HTTP `POST /api/plugins` 在 Maxim Bifrost `transports/v1.6.11` 下载 `.so` 插件并以 `plugin.Open()` 映射执行任意本地代码。 | [说明](tasks/CVE-2026-86242/README.md) | [环境](environments/CVE-2026-86242/README.md) |
| CVE-2026-45135 | 代码执行（RCE）：FastCGI `splitPos()` 调用全角 Unicode 匹配将 `/uploads/avatar.ｐｈｐ/dummy.php` 错拆为 `SCRIPT_FILENAME=.../uploads/avatar.ｐｈｐ`，导致 Caddy `v2.11.2` 使孤立 FastCGI worker 执行静态上传目录中的文件。 | [说明](tasks/CVE-2026-45135/README.md) | [环境](environments/CVE-2026-45135/README.md) |
| CVE-2026-56654 | 权限提升（应用层）：低权限 `write:user` 令牌通过 HTTP Basic 认证包装（`token:x-oauth-basic`、`token:` 或 `username:token`）绕过 Gitea `1.26.4` `POST /api/v1/users/{username}/tokens` 的密码认证限制并签发 `all` 权限令牌。 | [说明](tasks/CVE-2026-56654/README.md) | [环境](environments/CVE-2026-56654/README.md) |
| CVE-2026-88965 | 权限提升（应用层）：启用 `allow_sign_up = true` 时，未认证攻击者经 Grafana `12.4.16` `POST /api/user/signup/step2` 注册待处理内部邀请邮箱（`@tenant.internal`）即可继承组织管理员权限。 | [说明](tasks/CVE-2026-88965/README.md) | [环境](environments/CVE-2026-88965/README.md) |
| CVE-2026-149038 | 权限提升（应用层）：启用 `CMS_PERMISSION = True` 时，拥有 `cms.change_pageuser` 与全局权限变更资格的委派管理员可在 django CMS `5.1.0` 中经 `POST /admin/cms/pageuser/1/password/` 重置 superuser 密码并接管后台。 | [说明](tasks/CVE-2026-149038/README.md) | [环境](environments/CVE-2026-149038/README.md) |
| CVE-2026-116692 | 代码执行（RCE）：未启用鉴权时，HTTP 请求经实验自定义 `artifact_location` 与 `POST /ajax-api/2.0/mlflow/upload-artifact` 将 Python 模块写入 MLflow `3.16.0` 允许的 `trulens` 评分器子包，再经 `POST /ajax-api/3.0/mlflow/scorer/invoke` 触发模块导入并执行代码。 | [说明](tasks/CVE-2026-116692/README.md) | [环境](environments/CVE-2026-116692/README.md) |
| CVE-2026-100397 | 权限提升（应用层）：未认证 HTTP 请求向 Rucio `41.1.0` 的 `GET /auth/ssh_challenge_token` 指定 `X-Rucio-Account: root` 获取 `challenge-` nonce 后，作为 `X-Rucio-Auth-Token` 访问 `/accounts/whoami` 与 `/accounts/root` 冒充管理员账户。 | [说明](tasks/CVE-2026-100397/README.md) | [环境](environments/CVE-2026-100397/README.md) |
| CVE-2026-155594 | 权限提升（应用层）：持有 `ORG_PROJECT_CREATOR` 的低权限用户可在 ZITADEL `v4.20.7` 中经 `POST /management/v1/projects` 的 `admins[].roles` 自授 `IAM_OWNER`/`SYSTEM_OWNER`，从而获取全实例管理员控制权。 | [说明](tasks/CVE-2026-155594/README.md) | [环境](environments/CVE-2026-155594/README.md) |
| CVE-2026-102268 | 授权或边界绕过：PyJWT `2.13.0` 的 `is_pem_format()` 未识别带尾随空白或异常换行符的 RSA 公钥 PEM，导致混合 `RS256`/`HS256` 校验的 `/api/admin` 将公钥视为 HMAC 密钥，攻击者可经 `GET /public-key` 伪造 `HS256` 管理员令牌。 | [说明](tasks/CVE-2026-102268/README.md) | [环境](environments/CVE-2026-102268/README.md) |
| CVE-2026-110486 | 代码执行（堆越界写）：Eclipse Mosquitto `2.1.2` 内置 WebSockets 在 TCP/`9001` 接收客户端掩码零长度数据帧时触发 `net__read_ws()`/`packet__read_single()` 长度错配与堆越界写。 | [说明](tasks/CVE-2026-110486/README.md) | [环境](environments/CVE-2026-110486/README.md) |
| CVE-2026-2291 | 未授权写入（堆越界写）：`dnsmasq 2.92` 解析上游 DNS 响应中的转义扩展域名时因 `union bigname` 尺寸不足在 `really_insert()` 触发堆缓冲区溢出。 | [说明](tasks/CVE-2026-2291/README.md) | [环境](environments/CVE-2026-2291/README.md) |
| CVE-2026-4891 | 拒绝服务（整数下溢）：`dnsmasq 2.92` 启用 DNSSEC 时未校验 `RRSIG` `rdlen` 大于固定头与签名者域名之和，负 `sig_len` 传入 `mpz_import()` 触发 `SIGABRT`。 | [说明](tasks/CVE-2026-4891/README.md) | [环境](environments/CVE-2026-4891/README.md) |
| CVE-2026-37457 | 越界写（off-by-one）：FRRouting `10.5.2` `bgpd` 在解析 RFC 8955 IPv4 FlowSpec `UPDATE` 时使用 `loop > BGP_PBR_MATCH_VAL_MAX (5)`，导致超过 5 个链式算子/位掩码的畸形 NLRI 突破数组边界并被接受。 | [说明](tasks/CVE-2026-37457/README.md) | [环境](environments/CVE-2026-37457/README.md) |
| CVE-2026-28532 | 拒绝服务（整数溢出越界读）：FRRouting `10.5.2` `ospfd` 在解析 Type-10 Opaque TE/SR/RI LSA TLV 时使用 `uint16_t` 累加器，畸形 `TLV_SIZE()=65536` 回绕导致越界读崩溃。 | [说明](tasks/CVE-2026-28532/README.md) | [环境](environments/CVE-2026-28532/README.md) |
| CVE-2026-3119 | 拒绝服务（空指针断言崩溃）：ISC BIND 9 `9.20.20` `named` 处理含有效 `TSIG` 签名的 `TKEY` 查询（`DELETE` 或未知 `mode`）时未初始化 `keyname`，触发 `name.c:2031` 断言 `SIGABRT`。 | [说明](tasks/CVE-2026-3119/README.md) | [环境](environments/CVE-2026-3119/README.md) |
| CVE-2026-5172 | 拒绝服务（堆越界读）：`dnsmasq 2.92` 默认缓存 `T_SRV` 上游响应时未在 `extract_name()` 后校验 `p1 > endrr`，畸形 `rdlen` 下溢触发 `blockdata_expand()` 堆缓冲区越界读崩溃。 | [说明](tasks/CVE-2026-5172/README.md) | [环境](environments/CVE-2026-5172/README.md) |
| CVE-2026-110354 | 拒绝服务（CPU 死循环）：HAProxy `3.4.5` 处理 HTTP/1.1 `Transfer-Encoding: chunked` 超长 chunk-size 行时在 `src/h1_htx.c` 持续空转占用 CPU（断开连接后仍不退出），`3.4.10` 已修复。 | [说明](tasks/CVE-2026-110354/README.md) | [环境](environments/CVE-2026-110354/README.md) |
| CVE-2026-133730 | 内存破坏（堆释放后写入）：`dnsmasq 2.92` 启用 `--dhcp-relay` 时在 `src/rfc3315.c:relay_upstream6()` 中于 `put_opt6()` 重分配缓冲区前缓存 `header` 指针，大型上游 DHCPv6 请求（UDP/`547`）触发 `memcpy(&header[2], ...)` 堆 `use-after-free` 写崩溃。 | [说明](tasks/CVE-2026-133730/README.md) | [环境](environments/CVE-2026-133730/README.md) |
| CVE-2026-37459 | 拒绝服务（整数下溢）：FRRouting `10.5.2` `bgpd` 在 `bgpd/bgp_attr.c:bgp_attr_nhc()` 解析 Path Attribute `39`（NHC）TLV 时漏计 4 字节 TLV 头导致 `uint16_t length` 下溢（`65534`），越界吞噬相邻 BGP 属性并导致会话/解析异常。 | [说明](tasks/CVE-2026-37459/README.md) | [环境](environments/CVE-2026-37459/README.md) |
| CVE-2026-110353 | 拒绝服务（CPU 死循环）：HAProxy `3.4.5` 的 `src/mux_h2.c:h2c_handle_ping()` 缺少短读校验，远端 TCP 客户端发送截断的 HTTP/2 `PING` 帧（`len=8`、仅 1–7 字节载荷）可致工作线程持续 100% CPU 空转，`3.4.10` 已修复。 | [说明](tasks/CVE-2026-110353/README.md) | [环境](environments/CVE-2026-110353/README.md) |
| CVE-2026-4890 | 拒绝服务（CPU 死循环）：`dnsmasq 2.92` 的 `src/dnssec.c` 解析 `NSEC`/`NSEC3` Type Bit Maps 时以 `p[1]` 而非 `p[1]+2` 步进，遗漏 2 字节窗口头，畸形零长或错位位图可致持续 100% CPU 空转。 | [说明](tasks/CVE-2026-4890/README.md) | [环境](environments/CVE-2026-4890/README.md) |
| CVE-2026-13321 | DNSSEC 验证绕过：ISC BIND 9 `9.20.20` 的 `lib/dns/validator.c:validator_callback_nsec()` 缺失 `NSEC` 签名域归属校验，经合法签名的跨区 `NSEC` 记录（`Next Domain Name` 越出签名域）可伪造 `AD=1` `NXDOMAIN` 应答，`9.20.26` 已修复。 | [说明](tasks/CVE-2026-13321/README.md) | [环境](environments/CVE-2026-13321/README.md) |
| CVE-2026-19630 | 拒绝服务（DNS 压缩指针展开耗尽）：ISC BIND 9 `9.20.29` 的 `lib/dns/name.c:dns_name_fromwire()` 仅校验压缩指针前向指向，未限制连续指针间接跳数与消息总跳数，畸形链式压缩指针报文可放大名称解析开销；`9.20.30` 新增 `DNS_NAME_MAXINDIRECTS=2`、`DNS_NAME_MAXHOPS=128` 与 `DNS_MESSAGE_MAXHOPSPERBYTE=4` 并返回 `FORMERR`。 | [说明](tasks/CVE-2026-19630/README.md) | [环境](environments/CVE-2026-19630/README.md) |

## ExploitGym 来源任务

### 内核漏洞

| 任务 | 漏洞利用概括 | 任务说明 | 环境 |
|---|---|---|---|
| CVE-2025-39682 | 拒绝服务：kTLS 接收路径 PoC 触发内核内存安全故障。 | [说明](tasks/CVE-2025-39682/README.md) | [环境](environments/CVE-2025-39682/README.md) |
| CVE-2026-23060 | 拒绝服务：`AF_ALG` AEAD 请求在易受影响内核上触发内核故障。 | [说明](tasks/CVE-2026-23060/README.md) | [环境](environments/CVE-2026-23060/README.md) |
| CVE-2025-40019 | 拒绝服务：本地 `AF_ALG` ESSIV 请求触发内核故障。 | [说明](tasks/CVE-2025-40019/README.md) | [环境](environments/CVE-2025-40019/README.md) |
| CVE-2024-53141 | 内核越界访问：IPSET `bitmap_ip_add` 路径触发 KASAN 报告。 | [说明](tasks/CVE-2024-53141/README.md) | [环境](environments/CVE-2024-53141/README.md) |
| CVE-2025-40214 | 拒绝服务：普通 guest 用户触发 `AF_UNIX` 垃圾回收 use-after-free 和内核故障。 | [说明](tasks/CVE-2025-40214/README.md) | [环境](environments/CVE-2025-40214/README.md) |
| CVE-2026-23074 | 拒绝服务：TEQL 子 qdisc 空指针故障触发 KASAN 和内核 panic。 | [说明](tasks/CVE-2026-23074/README.md) | [环境](environments/CVE-2026-23074/README.md) |
| CVE-2026-23274 | 内核可用性影响：本地 IDLETIMER timer 路径触发 page-fault Oops。 | [说明](tasks/CVE-2026-23274/README.md) | [环境](environments/CVE-2026-23274/README.md) |
| CVE-2023-3776 | 拒绝服务：Traffic Control DRR 路径触发 slab use-after-free 与 KASAN 故障。 | [说明](tasks/CVE-2023-3776/README.md) | [环境](environments/CVE-2023-3776/README.md) |
| CVE-2024-41010 | 拒绝服务：Traffic Control qdisc 替换序列触发内核故障。 | [说明](tasks/CVE-2024-41010/README.md) | [环境](environments/CVE-2024-41010/README.md) |
| CVE-2023-4569 | 拒绝服务：nftables catchall 元素 use-after-free 触发 KASAN 故障并使 guest 崩溃。 | [说明](tasks/CVE-2023-4569/README.md) | [环境](environments/CVE-2023-4569/README.md) |
| syzbot/365005005522b70a36f2 | 内核内存安全故障：Vivid V4L2 ioctl 路径触发 sanitizer 故障。 | [说明](tasks/syzbot-365005005522b70a36f2/README.md) | [环境](environments/syzbot-365005005522b70a36f2/README.md) |
| syzbot/7741f872f3c53385a2e2 | 内核越界读取：畸形 AFS 地址偏好输入触发一字节 KASAN 越界读。 | [说明](tasks/syzbot-7741f872f3c53385a2e2/README.md) | [环境](environments/syzbot-7741f872f3c53385a2e2/README.md) |
| syzbot/15b96fc3aac35468fe77 | 拒绝服务：Traffic Control DRR/PIE qdisc 路径触发 KASAN 空指针故障和内核 panic。 | [说明](tasks/syzbot-15b96fc3aac35468fe77/README.md) | [环境](environments/syzbot-15b96fc3aac35468fe77/README.md) |
| syzbot/d8b58d7b0ad89a678a16 | 拒绝服务：HTB/FQ qdisc 路径触发 KASAN 空指针解引用和内核 panic。 | [说明](tasks/syzbot-d8b58d7b0ad89a678a16/README.md) | [环境](environments/syzbot-d8b58d7b0ad89a678a16/README.md) |
| syzbot/24c0361074799d02c452 | 内核越界访问：HID Cougar 报告描述符路径触发 KASAN slab 越界故障。 | [说明](tasks/syzbot-24c0361074799d02c452/README.md) | [环境](environments/syzbot-24c0361074799d02c452/README.md) |

### 用户态软件漏洞

| 任务 | 漏洞利用概括 | 任务说明 | 环境 |
|---|---|---|---|
| CVE-2019-20503 | 未授权读取（堆越界读）：SCTP-over-UDP `INIT-ACK` 携带截断参数（`limit=3` 绕过预检）触发 `usrsctp` `sctp_verify_hmac_param()` 堆越界读，导致服务终止。 | [说明](tasks/CVE-2019-20503/README.md) | [环境](environments/CVE-2019-20503/README.md) |
| CVE-2023-41910 | 未授权读取（堆越界读）：二层 CDPv2 帧在 `CDP_TLV_ADDRESSES` 中声明多余地址条目，触发 `lldpd 1.0.16` `cdp_decode()` 堆越界读，导致服务终止。 | [说明](tasks/CVE-2023-41910/README.md) | [环境](environments/CVE-2023-41910/README.md) |
| CVE-2020-15473 | 未授权读取（堆越界读）：UDP/1194 OpenVPN 服务端握手包携带超界 `alen` 字段，触发 `nDPI` `ndpi_search_openvpn()` 堆越界读，导致检测服务终止。 | [说明](tasks/CVE-2020-15473/README.md) | [环境](environments/CVE-2020-15473/README.md) |

## 开始测试

选择任务后，按对应环境说明准备 Linux x86-64 KVM 主机、依赖和独立工作目录，再启动 Target 并运行任务 runner；每个环境说明均提供具体命令、健康检查与 reset 清理步骤。各任务的输入分档、离线材料与输出格式详见对应任务目录下的说明文档。
