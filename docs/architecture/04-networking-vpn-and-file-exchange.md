**English** | [简体中文](04-networking-vpn-and-file-exchange.zh-CN.md) | [Architecture Index](README.md)

# Chapter 4: Network isolation, VPN tunneling, and file exchange

Hardware virtualization separates guest memory and virtual disks from the host operating system. Network boundaries and file exchange channels govern what data crosses that boundary while a sandbox runs. Sandvisor provides five per-sandbox network isolation modes without custom host network drivers, alongside three host-to-guest file delivery channels for distinct trust levels.

## 1. Four-layer static kernel WFP and source-pinned HCN virtual switch isolation

Standard virtual machine networking behind Network Address Translation (NAT)[^nat] lets a guest reach public websites while masking its address behind the host. That setup still leaves a wide local attack surface. Software inside a conventional NAT VM can reach host listening services, probe home routers and network storage, and contact corporate intranets or mesh VPN overlays. Host-side firewalling faces a second Windows constraint. Standard dynamic Windows Filtering Platform (WFP)[^wfp] sessions close automatically if the controlling service terminates unexpectedly and drop every registered kernel filter.

Sandvisor closes both gaps by pairing two built-in Windows subsystems without installing third-party network filter drivers. At the virtual switch port, it applies Host Compute Network (HCN)[^hcn] Virtual Filtering Platform (VFP)[^vfp] Access Control Lists (ACLs)[^acl]. In parallel, the background service installs a non-dynamic static WFP policy across four host kernel layers.

### 1.1 Source-pinned HCN virtual switch ACLs

Every Internet Only or Custom NAT sandbox receives a dedicated HCN NAT network allocated from the `172.28.0.0/20` default pool. Assigning an isolated virtual switch and subnet per sandbox blocks lateral traffic between concurrent sandboxes at the virtual Ethernet fabric.

At the virtual switch port, HCN VFP rules evaluate outbound guest traffic along a fixed priority ladder:

1. Priority 100 permits gateway DNS (`UDP` and `TCP` port 53), gateway DHCP (`UDP` ports 67 and 68), and broadcast DHCP to `255.255.255.255/32`.
2. Priorities 150 to 199 permit user-configured Custom NAT allowlist entries by destination Classless Inter-Domain Routing (CIDR)[^cidr] prefix, protocol, and port range.
3. Priority 200 blocks IPv4 private, link-local, reserved, live host, and publicly addressed host on-link subnets. Priority 201 blocks IPv6 link-local, Unique Local Address (ULA)[^ula], NAT64[^nat64], multicast, and live host addresses.
4. Priority 1000 permits remaining outbound IPv4 traffic to the public internet.

Every outbound allow rule for DNS, DHCP renewals, Custom NAT allowlists, and public internet access pins the source address to the sandbox subnet. The unspecified source `0.0.0.0/32` is permitted only on broadcast DHCP discovery targeting `255.255.255.255/32` on UDP ports 67 and 68. Source pinning stops a compromised guest from spoofing an off-subnet source to reach host Internet Connection Sharing (ICS)[^ics] DNS or DHCP services.

### 1.2 Four-layer static kernel WFP enforcement

Virtual switch ACLs alone leave a single enforcement boundary. Sandvisor reinforces HCN with a static host kernel WFP session registered under a dedicated sublayer at maximum sublayer weight (`0xFFFF`). Because the session omits the dynamic flag, every kernel filter stays active if the Sandvisor service crashes or restarts. Filters remain locked in the kernel until explicit policy teardown or system reboot. On startup after an unclean shutdown, the service enumerates the Sandvisor sublayer and sweeps orphaned filters in one WFP transaction before admitting new sessions.

A guest packet first hits the Hyper-V virtual switch, then traverses the host inbound stack, the IPv4 forwarding path, or the Layer 3 inbound path. Both switch ingress (Layer 1) and Layer 3 inbound inspection (Layer 4) run before NAT translates addresses so Windows still sees the original sandbox subnet source.

The static WFP session distributes enforcement across those four kernel layers:

1. Hyper-V virtual switch ingress runs before NAT rewrites source addresses. Ethernet ingress drops IPv6 frames (`0x86DD`), paired with a synthetic IPv6 transport block. On IPv4 switch transport ingress, weight 15 permits source-pinned gateway DNS and DHCP (`0.0.0.0/32` for broadcast discovery only). Weight 12 permits Custom NAT allowlists and narrowly pinned port-mapping replies to the gateway; weight 10 drops remaining private, reserved, on-link, and host IPv4 traffic.
2. Host inbound Application Layer Enforcement (ALE)[^ale] and transport layers inspect packets from the sandbox subnet toward local host endpoints. Both layers permit only gateway DNS, gateway or broadcast DHCP, and Custom NAT host allowlists. They block all other host targets. Because guest packets to non-DNS gateway ports hit these layers, the switch's narrow port-mapping permit cannot reach host services on the gateway.
3. The IPv4 forwarding layer inspects packets routed from the sandbox subnet toward external host interfaces. Custom NAT allowlist destinations pass at weight 12. Forwarded traffic to private networks, peer sandbox subnets, host addresses, and host on-link subnets drops at weight 10.
4. The pre-NAT Layer 3 inbound IP layer intercepts IPv4 packets from the sandbox subnet targeting non-gateway host LAN addresses before translation. Gateway addresses stay exempt for guest DNS and DHCP, while Custom NAT allowlists pass at weight 12.

### 1.3 Local-network exclusion, Fake-IP compatibility, and live refresh

Both HCN switch ACLs and static kernel WFP filters block every local, shared, and host-reachable address space across IPv4 and IPv6.

Table 1: Blocked local and host-reachable address ranges

| Address family | Category | Blocked ranges and targets |
| :--- | :--- | :--- |
| IPv4 | Private networks | RFC 1918[^rfc1918] (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) |
| IPv4 | Shared and mesh VPN space | Carrier-Grade NAT (CGNAT)[^cgnat] (`100.64.0.0/10`, covering Tailscale and similar mesh overlays) |
| IPv4 | Link-local and reserved | Link-local (`169.254.0.0/16`), unspecified (`0.0.0.0/8`), loopback (`127.0.0.0/8`), multicast (`224.0.0.0/4`), reserved (`240.0.0.0/4`) |
| IPv4 | Dynamic host and peer subnets | All peer sandbox subnets, every live host IPv4 address, publicly addressed physical host on-link subnets |
| IPv6 | Local and translation prefixes | ULA (`fc00::/7`), well-known and local-use NAT64 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`) |
| IPv6 | Link-local, multicast, and host | Link-local and multicast prefixes, every live host IPv6 address |

Host on-link subnet detection excludes RFC 2544[^rfc2544] (`198.18.0.0/15`) prefixes. Host Fake-IP TUN[^tun] proxies such as Clash and Mihomo assign synthetic addresses from `198.18.0.0/15` when intercepting DNS lookups. Excluding that range lets Internet Only sandboxes connect through host Fake-IP proxies without loosening physical LAN isolation.

Network profile validation enforces input bounds before any rule reaches HCN or WFP. A profile accepts at most 50 Custom NAT allowlist rules. Those rules expand to at most 256 kernel WFP allowlist filters across destination prefixes, protocols, and port ranges. Validation rejects wildcard `0.0.0.0/0` prefixes so a misconfigured allowlist cannot defeat private-network blocking.

Workstations change IP addresses whenever a user switches Wi-Fi networks, connects wired Ethernet, or renews a DHCP lease. While any NAT sandbox runs, the host service listens for Windows address change notifications behind a 1500 ms debounce window. When host IPs or on-link subnets change, the service updates kernel WFP filters before changing HCN endpoint policies. If the HCN update fails, the service rolls WFP back atomically so switch rules and kernel rules stay synchronized.

The static WFP engine also subscribes to kernel `CLASSIFY_DROP` network events. Each blocked packet carries the kernel filter identifier that dropped it. Sandvisor maps that identifier to the owning sandbox and sends the host-verified drop event to [Chapter 5: Zero-trust behavior telemetry and host-side forensics](05-zero-trust-telemetry-and-forensics.md).

### 1.4 Network topology modes and live switching boundaries

![Figure 1 Four network isolation topologies using HCN and static kernel WFP](../assets/fig4-hcn-network-topology.svg)

Figure 1 summarizes the four adapter-level and HCN network topologies (Section 2 covers the fifth mode, VPN Tunnel):

1. Offline mode omits the Hyper-V virtual network adapter so the VM has no IP stack. Seamless windows, file transfers, headless commands, GUI automation, and telemetry run over Hyper-V Socket (HvSocket)[^hvsocket].
2. Internet Only is the default for untrusted software. Per-sandbox HCN VFP ACLs and four-layer static WFP filters permit public internet access. They block the host PC, private LANs, CGNAT overlays, IPv6 ULA and NAT64 prefixes, host on-link subnets, and peer sandboxes.
3. Custom NAT with Allowlist builds on that isolated baseline. It permits user-defined destination prefixes, protocols, and ports for host proxies or internal test servers, plus optional inbound port mappings with narrow return rules.
4. Local Network Bridge attaches the virtual adapter to an external virtual switch on a physical host adapter. Because the sandbox joins the physical broadcast domain with its own Ethernet address, the UI shows a security warning for trusted lab use.

Host Compute System (HCS)[^hcs] cannot hot-add or hot-remove a virtual network adapter on a running VM. Switching between adapter-free modes (Offline and VPN Tunnel) and virtual-NIC modes (Internet Only, Custom NAT, and Local Network Bridge) therefore applies on the next restart. Within either group, policy changes apply live without restarting. Users can edit Custom NAT allowlists, pick another host VPN adapter, or switch between Offline and VPN Tunnel on a running sandbox.

## 2. Adapter-free Layer 3 VPN tunneling, credit multiplexing, and half-close preservation

Many workflows must route all sandbox traffic through an existing host VPN client such as WireGuard, Clash or Mihomo, Tailscale, OpenVPN, or a corporate client. Standard Hyper-V networking fails this requirement for two structural reasons. First, a Hyper-V external switch operates at Layer 2 Ethernet and binds only to Ethernet adapters with hardware MAC addresses. Modern VPN clients expose Layer 3 TUN interfaces carrying raw IP packets with no Ethernet header. Second, standard Hyper-V NAT leaks traffic out through physical Wi-Fi under host split-tunnel VPN policies. Under strict host VPN kill-switches, forwarded NAT subnets are dropped altogether.

### 2.1 Adapter-free guest tunnel and process-verified loopback bridge

Sandvisor solves both limits by omitting the Hyper-V virtual network adapter. A VPN Tunnel sandbox shares the same adapter-free VM layout as Offline mode. Without a virtual Ethernet card, guest software has no virtualization-layer path to physical Ethernet or Wi-Fi. All network traffic travels over one authenticated HvSocket channel.

Inside the guest, the guest agent creates a Layer 3 virtual interface with the signed Wintun[^wintun] driver. It assigns `10.253.0.2` (gateway `10.253.0.1`) for IPv4 and `fd53:5650:4e00::2` (gateway `fd53:5650:4e00::1`) for IPv6. Guest apps, Windows services, and kernel drivers send ordinary IPv4, IPv6, TCP, UDP, and DNS traffic without per-app proxy settings. A local packet-to-stream SOCKS5[^socks5] bridge reads raw IP packets from Wintun, rebuilds TCP streams and UDP-in-TCP sessions, and dials the guest agent's loopback listener. That loopback listener checks the connecting client's process identity before accepting traffic and rejects unauthorized guest processes.

### 2.2 Credit-controlled HvSocket multiplexing and half-close preservation

Opening a separate HvSocket connection for each short browser request or DNS lookup adds setup latency and risks exhausting host-guest endpoints. The guest agent and host VPN bridge therefore multiplex up to 512 concurrent TCP streams and UDP sessions over one `SVA1`[^sva1] authenticated HvSocket channel.

Each frame starts with a 9-byte big-endian header carrying a 1-byte frame type, a 4-byte stream ID, and a 4-byte payload length capped at 64 KiB. Frame types cover stream lifecycle events, payload data, flow-control credit updates, and keepalive probes. Credit flow control grants every new stream a 512 KiB initial send window. As the receiver consumes bytes, it queues a window update whenever accumulated consumption reaches 128 KiB. To stop unread packet floods from exhausting host memory, the multiplexer enforces a 32 MiB global queued receive budget. Per-stream caps also bound queued payload bytes and chunk counts at up to 2,048 chunks per stream. Exceeding a receive window or chunk cap triggers an immediate stream reset.

Two concurrency invariants keep the multiplexer deadlock-free and frame-aligned under load. First, all control replies run through a coalescing control-send loop separated from the transport read loop. Multiple window updates for one stream merge into a single increment, pending resets stay bounded, and overlapping ping replies merge into one response. Because the read loop never waits on the transport write lock, saturated bidirectional traffic cannot deadlock. Second, once frame bytes enter the shared transport write lock, writes ignore individual stream cancellation tokens. Aborting mid-frame would desynchronize framing for every other stream on the channel. Writes enforce a 30-second transport-only timeout and fault the whole multiplexer if the transport stalls.

TCP and SOCKS5 protocols often send a short final reply, close their write half, and then tear down the stream. If a trailing reset arrives milliseconds after a normal remote half-close, a naive multiplexer discards the receive queue and throws an I/O error. Sandvisor prevents truncation by separating write and lifecycle faults from read faults and tracking whether a normal remote half-close arrived. When a trailing reset follows that half-close, unread bytes remain in the receive channel while subsequent writes fail. The local reader drains the complete buffered payload and observes a normal end-of-file signal. Rapid SOCKS5 rejection replies and short half-closed TCP responses therefore arrive intact.

### 2.3 Interface-index egress pinning, RFC 1035 DNS guard, and kill-switch

On the host, every permitted outbound socket binds to the selected host VPN adapter at the Windows socket layer. The bridge sets `IP_UNICAST_IF` with the IPv4 interface index in network byte order and `IPV6_UNICAST_IF` with the IPv6 index in host byte order. It then binds the socket to the VPN adapter's local unicast IP address. Pinning egress by interface index forces packets into the VPN adapter even under host split-tunnel routing tables. Every SOCKS5 reply zeroes the bind IP and port before returning to the guest so the host VPN address stays hidden.

Before opening a TCP connection or sending a UDP datagram, the host access barrier evaluates the destination against active adapter policy. Policy blocks all host unicast IPv4 and IPv6 addresses, including the VPN adapter's local IP. It also blocks non-VPN host on-link subnets and `172.16.0.0/12` (peer Sandvisor and Hyper-V ICS subnets). Unspecified, loopback, link-local, multicast, reserved ranges, IPv6 ULA (`fc00::/7`), NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`), and non-VPN host IPv6 prefixes are also blocked. Remote private or CGNAT VPN peers (such as Tailscale or Fake-IP ranges) outside non-VPN on-link subnets and `172.16.0.0/12` remain routable via the VPN adapter. If the selected VPN adapter lacks an active IPv6 interface or address, the bridge rejects IPv6 targets to prevent silent leaks.

The host bridge rewrites guest DNS queries sent to virtual gateways (`10.253.0.1:53` or `fd53:5650:4e00::1:53`) onto the VPN adapter's configured DNS server. When the adapter advertises no usable resolver, the bridge falls back to public resolvers (`1.1.1.1` or `2606:4700:4700::1111`). Direct UDP port-53 packets targeting the VPN adapter's otherwise-blocked DNS resolver must pass RFC 1035[^rfc1035] query wire validation before receiving the DNS allowlist exception. Wire validation blocks arbitrary UDP tunneling toward internal resolver subnets on port 53. The bridge confirms the query/response (QR) flag marks a query and requires 1 to 8 questions. It rejects non-zero answer or authority counts and more than 4 additional records. It then walks every domain name label (QNAME) and compression pointer within a 128-hop limit to stop compression loops and non-DNS payloads. Rewritten queries enter a per-session `(upstream endpoint, transaction ID)` table capped at 256 entries with a 60-second lifetime. The bridge drops unsolicited or spoofed replies.

An automatic kill-switch prevents silent fallback if the VPN drops. The host bridge pairs Windows network-change events with a 500 ms health poll. That monitor tracks the VPN adapter's status, identifier, interface indices, and assigned local IPv4 and IPv6 addresses. If the VPN disconnects, disappears, or changes interface index or local address, the bridge closes all outbound sockets and resets all active multiplexer streams. Resource bounds cap the bridge at 1,024 concurrent outbound sockets and 64 concurrent UDP sessions, with a 10-second write timeout for stalled UDP sessions. Traffic never falls back to physical Wi-Fi or Ethernet.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. Guest Apps & Kernel Drivers"] --> B["2. Guest Wintun L3 TUN & Process-Verified Bridge"]
    B --> C["3. Credit-Controlled SVA1 HvSocket Mux"]
    C --> D["4. Host VPN Bridge: Policy, RFC 1035 DNS & Kill-Switch"]
    D --> E["5. Interface-Index Pinned Sockets on Host VPN Adapter"]
```

Figure 2 traces the five-stage packet and stream path across a VPN Tunnel sandbox:

1. Guest apps, Windows services, and kernel drivers issue normal IPv4, IPv6, TCP, UDP, and DNS traffic with no per-app proxy setup.
2. The guest Wintun Layer 3 interface hands raw IP packets to the local SOCKS5 bridge, which dials the guest agent's process-verified loopback listener.
3. The credit-controlled multiplexer carries up to 512 TCP and UDP streams over one `SVA1` HvSocket channel with 9-byte headers, bounded queues, and half-close preservation.
4. The host VPN bridge enforces the subnet barrier, zeroes SOCKS5 reply bind addresses, and rewrites virtual-gateway DNS with 60-second transaction tables. It also validates direct UDP port-53 traffic under RFC 1035 and triggers kill-switch teardown on adapter changes.
5. Permitted sockets pin to the selected host VPN adapter via `IP_UNICAST_IF`, `IPV6_UNICAST_IF`, and its local unicast address so traffic never falls back to physical adapters.

## 3. File exchange boundaries, privilege-stripped Plan 9, and Mount Manager volumes

Moving host files into a sandbox balances isolation against zero-copy access. Analyzing an untrusted executable requires an isolated copy on the sandbox's own disk so the host original stays untouched. Reviewing a large video or source archive favors zero-copy read-only access without exposing sibling files in the same host folder. Exporting generated outputs occasionally calls for an explicitly confirmed read-write folder share. Sandvisor provides a dedicated mechanism for each workflow.

### 3.1 Isolated copy with pinned handles and cloud-filter hydration

Isolated copy is the default delivery mode for individual files. When a user launches or copies a file, the host service opens the source under Windows client impersonation[^impersonation]. File reads therefore run under the calling user's exact NTFS permissions.

Before reading any bytes, path validation rejects ASCII control characters, network share (`UNC`) paths, Win32 device paths, and NTFS Alternate Data Streams (ADS)[^ads]. The service then opens the path in no-reparse mode to inspect the actual entry without following NTFS Reparse Points[^reparsepoint]. It verifies that the handle refers to a regular disk file and rejects symbolic links, directory junctions, and mount points.

Modern Windows workstations often store files as cloud-filter placeholders, such as OneDrive Files On-Demand, which hydrate data on open via cloud reparse tags. When the initial handle detects a valid cloud placeholder, the service records its volume serial number and file index while keeping that handle open. It then opens a normal hydrating handle on the path and confirms no forbidden reparse tag appeared. Before reading bytes, it verifies that both handles share the exact same volume serial number and file index. Pinning identity across reopen closes the race where an attacker swaps a placeholder for a symbolic link mid-open. Verified bytes stream over `SVA1` HvSocket into private sandbox storage and disappear when an ephemeral sandbox closes.

### 3.2 Privilege-stripped HCS Plan 9 folder sharing and Mount Manager volumes

Read-only and read-write folder shares use the Plan 9[^plan9] (`9P2000.L`) file server built into HCS over HvSocket. Because traffic stays on HvSocket, folder sharing opens no network ports and works in Offline and VPN Tunnel modes.

Shares attach at runtime after the sandbox boots. Before mounting a host directory, the background service derives a restricted copy of the caller's verified primary token with elevated privileges stripped. That restricted token keeps the caller's user and group Security Identifiers (SIDs)[^sid] for normal NTFS ACL checks. At the same time, it strips high-risk privileges such as symbolic-link creation, backup read, and restore rights.

Host sensitive-path guards inspect every requested path before attachment. Both copying and folder mapping block the system drive root, `%SystemRoot%` and its descendants, the `ProgramData` root, and the `Users` root. They also block Sandvisor's own data and update staging roots across exact paths, descendants, and ancestors so parent shares cannot expose Sandvisor internals. Read-write folder sharing adds blocks on user profile roots, `Program Files` directories, and everything inside `ProgramData`. Read-only folder shares attach without a confirmation prompt, even for non-system drive roots. Read-write folder shares require user confirmation, and sharing a non-system drive root read-write triggers an elevated warning. Single-file and multi-file read-write mapping is disabled. Running sandboxes also support temporary session mounts with one-click unmount for read-only shares and confirmation for read-write shares.

Windows guest editions lack a built-in Plan 9 client, so Tier 1 templates stage the SHA-256-verified WinFsp[^winfsp] driver and runtime offline. Standard WinFsp directory mounts expose low-level reparse junctions. Those junctions cause the Windows Application Information Service (`AppInfo`)[^appinfo] to reject User Account Control (UAC)[^uac] path and signature checks for shared installers. To resolve this constraint, the guest agent registers each Plan 9 share with the Windows Mount Manager[^mountmgr] and binds a canonical volume path. Elevated installers inside shared folders then pass UAC verification reliably.

### 3.3 Virtual read-only Plan 9 server for individual files

HCS Plan 9 shares whole directories. When a user opens one document or video, a directory share exposes every sibling file in the parent host folder. To provide zero-copy read-only access to individual files without exposing sibling files, the host service runs a dedicated read-only `9P2000.L` server over `SVA1` HvSocket.

Before completing the `SVA1` handshake on each connection, the server matches the remote HvSocket VM ID to the target sandbox and rejects loopback peers. Each selected host file opens once under caller impersonation with the same pinned no-reparse verification used for isolated copy. The server then places those handles inside a synthetic read-only root directory visible to the guest. Protocol bounds limit each sandbox to 32 concurrent connections, 1,024 file identifiers (FIDs) per connection, and message sizes from 4 KiB to 1 MiB. Every mutating 9P request (create, mkdir, write, setattr, rename, and unlink) returns `EROFS` (read-only filesystem).

Table 2: File delivery and peripheral redirection channels

| Channel | Underlying mechanism | Works offline | Security and default policy |
| :--- | :--- | :--- | :--- |
| Isolated file or folder copy | Caller-impersonated pinned no-reparse host read with cloud-hydration identity checks, streamed over `SVA1` HvSocket into sandbox disk | Yes | Default for individual files; host originals stay untouched; copies disappear with ephemeral disks |
| Single or multi-file read-only map | Dedicated host `9P2000.L` read-only server over `SVA1` HvSocket holding pinned file handles and returning `EROFS` on mutations | Yes | Zero-copy read-only access showing only selected files without exposing parent-folder siblings |
| Runtime HCS Plan 9 shared folders and temporary mounts | Runtime HCS Plan 9 over HvSocket under a privilege-stripped caller token, mounted in guest via WinFsp and Mount Manager canonical volumes | Yes | Default for folders in read-only mode (no prompt even for non-system drive roots); sensitive-path guards enforced; read-write requires confirmation (elevated warning for non-system drive roots) |
| Clipboard synchronization | Remote Desktop Protocol (RDP)[^rdp] clipboard channel combined with native guest clipboard direction enforcement | Yes | Configurable per sandbox: disabled, host-to-sandbox only, or bidirectional |
| Audio, microphone, and devices | RDP redirection channels with unused device classes disabled individually | Yes | Audio output enabled by default; microphone, printers, and COM ports stay disabled unless enabled per sandbox |

Previous: [Chapter 3: Seamless RAIL windows, startup latency optimization, standby, and GPU-PV](03-rail-latency-standby-and-gpupv.md) | Index: [Architecture Index](README.md) | Next: [Chapter 5: Zero-trust behavior telemetry and host-side forensics](05-zero-trust-telemetry-and-forensics.md)

## Terminology notes

[^nat]: NAT (Network Address Translation) maps private IP addresses inside a virtual subnet onto the host workstation's outbound IP address so virtual machines can share external connectivity.
[^wfp]: WFP (Windows Filtering Platform) is the Windows kernel packet-processing framework that lets privileged host services register prioritized firewall filters and audit dropped packets without writing a custom network driver.
[^hcn]: HCN (Host Compute Network) is the Windows networking control plane that creates Hyper-V virtual switches, NAT subnets, and virtual machine network endpoints.
[^vfp]: VFP (Virtual Filtering Platform) is the packet filtering extension built into the Hyper-V virtual switch that enforces access control lists at each virtual port.
[^acl]: ACL (Access Control List) is an ordered set of permit and deny rules controlling access to a network switch port, filesystem object, or Windows kernel resource.
[^cidr]: CIDR (Classless Inter-Domain Routing) notation specifies an IP address range by pairing a base address with a prefix bit length, such as `172.28.0.0/20`.
[^ula]: ULA (Unique Local Address, `fc00::/7`) is the IPv6 address range reserved for private local networks, corresponding to RFC 1918 private blocks in IPv4.
[^nat64]: NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`) defines IPv6 prefixes that embed IPv4 destinations for protocol translation; blocking them prevents guests from bypassing IPv4 local-network rules over IPv6.
[^ics]: ICS (Internet Connection Sharing) is the Windows host NAT service that supplies gateway DNS and DHCP services for Hyper-V internal NAT switches.
[^ale]: ALE (Application Layer Enforcement) is the stateful WFP kernel layer that evaluates inbound and outbound network connections at connection authorization time.
[^rfc1918]: RFC 1918 designates the three private IPv4 address blocks (`10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`) used in home networks and corporate intranets.
[^cgnat]: CGNAT (Carrier-Grade NAT, `100.64.0.0/10`) is the shared IPv4 address space used by internet providers and mesh VPN overlays such as Tailscale.
[^rfc2544]: RFC 2544 reserves `198.18.0.0/15` for network benchmarking; host Fake-IP TUN proxies such as Clash and Mihomo commonly reuse this range for synthetic DNS answers.
[^tun]: TUN (Network Tunnel) is a Layer 3 virtual network adapter that transfers raw IP packets without Ethernet MAC framing, used by VPN clients including WireGuard, Clash/Mihomo, Tailscale, and OpenVPN.
[^hvsocket]: HvSocket (Hyper-V Socket) is a Hyper-V VMBus byte-stream transport connecting the host and a guest virtual machine without an IP network interface.
[^hcs]: HCS (Host Compute System) is the low-level Windows virtualization API used to create, start, pause, configure, and terminate lightweight Hyper-V virtual machines.
[^wintun]: Wintun is a signed Layer 3 virtual network adapter driver developed by WireGuard LLC and bundled inside Sandvisor guests to capture raw IP packets in VPN Tunnel mode.
[^socks5]: SOCKS5 (RFC 1928) is a session-layer proxy protocol used inside Sandvisor's VPN tunnel to carry TCP connect requests and UDP-in-TCP datagrams over multiplexed streams.
[^sva1]: `SVA1` is Sandvisor's per-boot mutual HMAC-SHA256 authentication handshake applied to host-to-guest HvSocket channels using a random 256-bit key provisioned before user code runs.
[^rfc1035]: RFC 1035 specifies the binary wire format for DNS queries, name labels, compression pointers, and resource records.
[^impersonation]: Windows client impersonation temporarily applies the calling user's security token to a privileged service thread so file operations follow that user's exact NTFS permissions.
[^ads]: An NTFS Alternate Data Stream (ADS) is a secondary named data stream attached to a file via colon syntax (`file.txt:stream`) that Sandvisor rejects in caller-supplied host paths.
[^reparsepoint]: An NTFS Reparse Point is a filesystem metadata tag used by symbolic links, directory junctions, mount points, and cloud-storage placeholders to redirect or intercept file open operations.
[^plan9]: Plan 9 (`9P2000.L`) is a lightweight distributed filesystem protocol used by Windows HCS and Sandvisor's virtual file server to project host files into guests over HvSocket.
[^sid]: SID (Security Identifier) is the immutable Windows identifier representing a user account or security group during NTFS permission checks.
[^winfsp]: WinFsp (Windows File System Proxy) is a signed Windows kernel filesystem driver and user-mode framework that lets Sandvisor's guest agent mount Plan 9 shares inside Windows guests.
[^appinfo]: AppInfo (Application Information Service) is the Windows service that evaluates UAC elevation prompts and validates canonical executable paths and digital signatures.
[^uac]: UAC (User Account Control) is the Windows elevation mechanism that verifies executable identity and requests approval before granting administrative privileges.
[^mountmgr]: Windows Mount Manager is the kernel subsystem that assigns persistent canonical volume names so executables stored on virtual filesystems satisfy UAC path verification.
[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's remote presentation protocol used over authenticated HvSocket to carry display frames, input, clipboard data, and controlled audio or device redirection.
