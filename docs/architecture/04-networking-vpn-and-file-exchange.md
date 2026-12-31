**English** | [简体中文](04-networking-vpn-and-file-exchange.zh-CN.md) | [Architecture Index](README.md)

# Chapter 4: Network isolation, VPN tunneling, and file exchange

A virtual machine has its own memory and its own virtual disks, and both are kept apart from the PC. Some data still has to cross this boundary while a sandbox runs, mainly through the network and through file exchange. This chapter explains how Sandvisor controls both. The PC that runs Sandvisor is called the host, and the Windows system inside the virtual machine is called the guest. Each sandbox uses one of five network modes. None of them needs a custom network driver on the host. Files reach the guest in three ways, which suit different levels of trust.

## 1. Network filtering on the virtual switch and in the host kernel

Most virtual machines reach the internet through Network Address Translation (NAT)[^nat]. They use the network connection of the host, and other computers see only the address of the host. This hides the virtual machine, but it does not isolate the host. Software in the guest can still contact services on the host, home routers, and network storage. It can also reach a company network, or a private network that VPN software builds between devices.

A firewall on the host faces another problem. The Windows Filtering Platform (WFP)[^wfp] is the part of Windows that filters network traffic. Its usual rules are dynamic, which means that they belong to the program that created them. If that program ends unexpectedly, Windows removes the rules, and the protection is gone.

Sandvisor solves both problems with two features of Windows and installs no network filter driver from another vendor. The first set of rules works on the virtual switch, which connects virtual machines to the network much like a physical switch connects computers. Sandvisor creates these rules through the Host Compute Network (HCN)[^hcn]. The Virtual Filtering Platform (VFP)[^vfp] applies them as Access Control Lists (ACLs)[^acl] at the port of each sandbox. The second set consists of static WFP rules, which check traffic at four points in the host kernel. The background service installs them, and they remain active even if the service crashes.

### 1.1 Rules on the virtual switch

Each sandbox in Internet Only or Custom NAT mode receives its own NAT network with its own subnet. The addresses come from the range `172.28.0.0/20` by default. The separate subnets and the rules below prevent sandboxes that run at the same time from contacting each other.

The port of the virtual switch checks all outgoing traffic of the guest. Rules with a lower number are checked first:

1. Priority 100 allows what the guest needs to join the network. This covers DNS requests to the gateway (`UDP` and `TCP` port 53) and DHCP requests to the gateway (`UDP` ports 67 and 68). DHCP broadcasts to `255.255.255.255/32` are allowed as well. The gateway is the host address through which the guest reaches other networks. DNS translates names into addresses, and DHCP assigns an address to the guest.
2. Priorities 150 to 199 allow the destinations that the user has entered for Custom NAT. Each entry names a protocol, a port range, and an address range in Classless Inter-Domain Routing (CIDR)[^cidr] notation.
3. Priority 200 blocks IPv4 addresses in private, link-local, and reserved ranges. It also blocks all current addresses of the host and the networks to which the host is directly connected, even if they use public addresses. Priority 201 does the same for IPv6. It blocks link-local addresses, Unique Local Addresses (ULA)[^ula], NAT64[^nat64] addresses, multicast addresses, and the current addresses of the host.
4. Priority 1000 allows all other IPv4 traffic to the public internet.

Every rule that allows traffic also checks the source address, which must belong to the subnet of the sandbox. There is one exception. A guest that has no address yet uses the source `0.0.0.0/32`. This source is allowed only for DHCP broadcasts to `255.255.255.255/32` on UDP ports 67 and 68. The source check stops malicious software in the guest from using a false address. Without it, such software could reach the DNS or DHCP service that Internet Connection Sharing (ICS)[^ics] provides on the host.

### 1.2 Static WFP rules at four points in the host kernel

Rules on the virtual switch alone would be a single layer of protection. Sandvisor therefore adds static WFP rules in the host kernel. They form a group of their own with the highest priority that WFP offers. A static rule does not depend on the program that created it, so it stays active when the background service crashes or restarts. It disappears only when Sandvisor removes it or when the PC restarts. After a crash, the service looks for rules left over from the previous run. It removes them in a single operation before it accepts new sandboxes.

A packet from the guest first reaches the virtual switch. It then enters the host itself or passes through the host to another network. On the way, NAT replaces the address of the sandbox with the address of the host. The first and the fourth check in the list below take place before this replacement, so Windows can still see which sandbox sent the packet.

The static rules check traffic at the following four points. If several rules match, the rule with the highest weight decides:

1. The first point is the entrance of the virtual switch, before NAT replaces the source address. All IPv6 traffic is dropped here, both as Ethernet frames and at the transport layer. For IPv4, weight 15 allows DNS and DHCP to the gateway, with the same source check as on the switch. The source `0.0.0.0/32` is accepted only for DHCP broadcasts. Weight 12 allows Custom NAT destinations and the replies that port mapping needs, but these replies may go only to the gateway. Weight 10 drops all other IPv4 traffic to private, reserved, and directly connected networks and to the host.
2. The second point covers connections from the sandbox to the host itself. The Application Layer Enforcement (ALE)[^ale] layer and the transport layer of WFP check them. Both allow only DNS to the gateway, DHCP to the gateway or as a broadcast, and host services that the user has allowed for Custom NAT. All other connections to the host are blocked. Packets to other ports of the gateway also pass this point. The port mapping rule at the first point therefore cannot be used to reach host services.
3. The third point covers traffic that the host forwards to other networks. Custom NAT destinations pass with weight 12. Traffic to private networks, other sandboxes, host addresses, and networks directly connected to the host is dropped with weight 10.
4. The fourth point covers IP packets that arrive at the host, before their address is translated. It drops IPv4 packets from the sandbox to the addresses that the host has on the local network. The gateway address is exempt, because the guest needs it for DNS and DHCP. Custom NAT destinations pass with weight 12.

### 1.3 Blocked addresses, proxy compatibility, and address changes

The rules on the switch and the rules in the kernel block the same addresses. They cover all local and shared address ranges and every address through which the guest could reach the host, for both IPv4 and IPv6.

Table 1: Blocked local and host-reachable address ranges

| Address family | Category | Blocked ranges and targets |
| :--- | :--- | :--- |
| IPv4 | Private networks | RFC 1918[^rfc1918] (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) |
| IPv4 | Shared addresses and VPN networks between devices | Carrier-Grade NAT (CGNAT)[^cgnat] (`100.64.0.0/10`, which Tailscale and similar programs use) |
| IPv4 | Link-local and reserved | Link-local (`169.254.0.0/16`), unspecified (`0.0.0.0/8`), loopback (`127.0.0.0/8`), multicast (`224.0.0.0/4`), reserved (`240.0.0.0/4`) |
| IPv4 | Host and other sandboxes | The subnets of all other sandboxes, all current IPv4 addresses of the host, and directly connected physical networks of the host that use public addresses |
| IPv6 | Local and translated addresses | ULA (`fc00::/7`), public and local NAT64 ranges (`64:ff9b::/96`, `64:ff9b:1::/48`) |
| IPv6 | Link-local, multicast, and host | Link-local and multicast ranges, all current IPv6 addresses of the host |

One range is deliberately left open when Sandvisor looks for networks directly connected to the host. This is `198.18.0.0/15`, defined in RFC 2544[^rfc2544]. Proxy programs such as Clash and Mihomo create a virtual network adapter, called TUN[^tun], and use a method known as Fake-IP. They answer DNS requests with placeholder addresses from this range and later pass the traffic on to the real destination. Because the range stays open, an Internet Only sandbox can use such a proxy on the host. The physical local network remains blocked.

Sandvisor checks a network configuration before it creates any rules. A configuration can contain at most 50 Custom NAT rules. Depending on their address ranges, protocols, and ports, these rules may produce at most 256 WFP rules in the kernel. The entry `0.0.0.0/0`, which stands for every address, is rejected. It would cancel the protection of private networks.

The addresses of a PC change when the user joins another Wi-Fi network, connects a network cable, or renews a DHCP address. While a NAT sandbox runs, Windows notifies the background service of such changes. The service waits 1500 ms, so that several changes in quick succession are handled together. It then updates the WFP rules first and the rules on the virtual switch second. If the second step fails, the service restores the previous WFP rules, so both sets always match.

WFP also reports every packet that it blocks and names the rule that blocked it. Sandvisor uses this information to find the sandbox that sent the packet. The host has seen such an event itself and does not have to rely on the guest. The event becomes part of the behavior record described in [Chapter 5: Zero-trust behavior telemetry and host-side forensics](05-zero-trust-telemetry-and-forensics.md).

### 1.4 Network modes and changes while a sandbox runs

![Figure 1 Four network modes and their isolation](../assets/fig4-hcn-network-topology.svg)

Figure 1 shows four of the five network modes. Section 2 explains the fifth mode, VPN Tunnel.

1. Offline mode creates no virtual network adapter, so the sandbox has no network connection at all. App windows, file transfer, command execution, interface automation, and behavior recording still work. They use Hyper-V Socket (HvSocket)[^hvsocket], a direct connection between host and guest.
2. Internet Only is the default mode for software that is not trusted. The rules on the switch and in the kernel allow the public internet. They block the host, private networks, CGNAT addresses, IPv6 ULA and NAT64 addresses, networks directly connected to the host, and other sandboxes.
3. Custom NAT starts with the same rules and adds exceptions that the user chooses. The user can allow certain addresses, protocols, and ports, for example for a proxy on the host or a test server on the local network. Port mapping can also forward incoming connections to the sandbox, and narrow rules then allow only the replies.
4. Local Network Bridge connects the sandbox to a physical network adapter of the host through an external virtual switch. The sandbox then appears on the local network as a separate device with its own Ethernet address. The interface shows a security warning, because this mode is meant only for trusted test environments.

The Host Compute System (HCS)[^hcs], which runs the virtual machines, cannot add or remove a virtual network adapter while a virtual machine is running. The modes therefore form two groups. Offline and VPN Tunnel use no adapter, while Internet Only, Custom NAT, and Local Network Bridge use one. A change from one group to the other takes effect after the next restart of the sandbox. A change within a group takes effect immediately. Users can edit the Custom NAT rules, choose another VPN adapter of the host, or switch between Offline and VPN Tunnel while the sandbox runs.

## 2. VPN tunnel without a virtual network adapter

Some users need all traffic of a sandbox to pass through a VPN program that already runs on the host. Examples are WireGuard, Clash, Mihomo, Tailscale, OpenVPN, and company VPN clients. The usual Hyper-V networks cannot do this, for two reasons. First, an external virtual switch carries Ethernet frames and can be connected only to Ethernet adapters with a hardware (MAC) address. Current VPN programs create a TUN adapter instead, which carries plain IP packets without Ethernet frames. Second, many VPN programs handle only part of the traffic, which is called split tunneling. NAT traffic can then leave through the physical Wi-Fi adapter and bypass the VPN. If the VPN program blocks everything outside the VPN, the NAT traffic is dropped completely.

### 2.1 The tunnel inside the guest

Sandvisor solves both problems by leaving out the virtual network adapter, as in Offline mode. The virtual machine then has no path to the Ethernet or Wi-Fi adapter of the host that guest software could use. All network traffic passes through one authenticated HvSocket channel.

The guest agent is the Sandvisor service that runs in the guest. It creates a virtual network interface with the signed Wintun[^wintun] driver. The interface has the IPv4 address `10.253.0.2` and the gateway `10.253.0.1`. For IPv6, the address is `fd53:5650:4e00::2` and the gateway is `fd53:5650:4e00::1`. Apps, Windows services, and kernel drivers use this interface like any other network adapter. IPv4, IPv6, TCP, UDP, and DNS work without proxy settings in the individual apps.

The interface delivers single IP packets, but the tunnel carries complete connections. A small program in the guest, the SOCKS5[^socks5] bridge, converts one into the other. It reads the packets from Wintun, rebuilds the TCP connections, and packs UDP data into TCP connections. It then connects to the guest agent over a local address that only the guest can reach. The guest agent checks which process is connecting and rejects every process that is not authorized.

### 2.2 Many connections over one HvSocket channel

A browser opens many short connections, and each DNS request adds another. A separate HvSocket connection for each of them would cost time and could use up the connections available between host and guest. The guest agent and the VPN bridge on the host therefore send everything over one shared channel, a method called multiplexing. The channel is authenticated with `SVA1`[^sva1]. It carries up to 512 TCP connections and UDP sessions at the same time.

All data is divided into frames. Each frame begins with a 9-byte header that states its type, the connection it belongs to, and the length of its data. One frame carries at most 64 KiB. Some frames contain data. Others open or close a connection, control the data flow, or test whether the channel still works.

Flow control keeps a fast sender from overloading a slow receiver. It is based on credit, which is the amount of data that the sender may send before the receiver allows more. Each new connection starts with a credit of 512 KiB. Whenever the receiver has processed another 128 KiB, it grants new credit. All unread data together is limited to 32 MiB, which protects the memory of the host. A single connection may have at most 2,048 waiting data blocks, and its waiting bytes are limited as well. If the other side exceeds the credit or the block limit, the connection is closed immediately.

Two rules keep the channel reliable under heavy load. The first rule ensures that the two sides never wait for each other forever. Receiving and replying are separate tasks, so receiving never has to wait for a reply to be sent. Replies are also combined where possible. Several credit messages for one connection become one message, and so do several answers to connection tests. The number of waiting close messages is limited. The second rule protects the boundaries between frames. Once a frame has been started, it is always sent completely, even if its connection is cancelled in the meantime. Half a frame would make the following frames of all other connections unreadable. If the channel accepts no data for 30 seconds, the whole channel is closed.

Many programs end a connection in two steps. They send a short last reply and announce that no more data will follow, which is called a half-close. Then they close the connection completely. The message for the second step can arrive only milliseconds later, before the receiver has read the last reply. A simple implementation would discard the unread data and report an error. Sandvisor remembers that the normal end was announced and keeps the unread data. Further writing fails, but the receiver can still read everything and then sees a normal end. Short last replies, such as a refusal from SOCKS5, therefore arrive complete.

### 2.3 Output through the VPN adapter, address checks, and the kill switch

The VPN bridge is part of the background service. It opens the actual connections to the internet on behalf of the guest. Windows normally chooses the network adapter for a connection from its routing table. With split tunneling, this could be the physical adapter. The bridge therefore sets the adapter for each connection itself, with the Windows options `IP_UNICAST_IF` for IPv4 and `IPV6_UNICAST_IF` for IPv6. It also uses the local address of the VPN adapter as the source address. All packets then leave through the chosen VPN adapter, whatever the routing table says. Each SOCKS5 reply to the guest contains zeros in place of the address and port used on the host. The guest therefore does not learn the VPN address of the host.

The bridge checks the destination before it opens a TCP connection or sends a UDP packet. It blocks all IPv4 and IPv6 addresses of the host, including the address of the VPN adapter itself. It also blocks networks to which the host is directly connected outside the VPN, and the range `172.16.0.0/12`, which contains other sandboxes and Hyper-V networks. Unspecified, loopback, link-local, multicast, and reserved addresses are blocked too. For IPv6, the same applies to ULA (`fc00::/7`), NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`), and the address ranges of the host outside the VPN. Private and CGNAT addresses at the other end of the VPN remain reachable if they lie outside these blocked networks. Examples are Tailscale devices and Fake-IP addresses. If the chosen VPN adapter has no active IPv6 interface or address, the bridge rejects IPv6 destinations. Such traffic could otherwise leave outside the VPN unnoticed.

The guest sends its DNS requests to the virtual gateway (`10.253.0.1:53` or `fd53:5650:4e00::1:53`). The bridge forwards them to the DNS server that is configured for the VPN adapter. If the adapter has no usable DNS server, the bridge uses a public one (`1.1.1.1` or `2606:4700:4700::1111`). It remembers the server and the transaction number of each forwarded request. This list holds at most 256 entries per session, and each entry is valid for 60 seconds. The bridge drops every reply that does not match an entry, including forged replies.

A guest program can also send DNS requests directly to the DNS server of the VPN adapter. This works even if the address of that server would otherwise be blocked. This exception applies only to UDP packets to port 53 that really are DNS requests. Without a check, a program could use port 53 to send any data into an internal network. The bridge therefore compares each packet with the format defined in RFC 1035[^rfc1035]. The packet must be marked as a request and contain 1 to 8 questions. It must contain no answer or authority records and at most 4 additional records. The bridge also reads every domain name in the packet. DNS can shorten a name with references to other parts of the packet, and a malicious packet could make these references run in a circle. The bridge therefore stops after 128 steps and rejects the packet.

If the VPN is lost, the traffic must not continue over the normal connection. A kill switch ensures this by stopping all traffic. The bridge receives network change messages from Windows and also checks the VPN adapter every 500 ms. It watches the status, identifier, interface numbers, and local IPv4 and IPv6 addresses of the adapter. The VPN may disconnect or disappear, or an interface number or local address may change. In each case, the bridge closes all outgoing connections and ends every connection in the tunnel. The traffic never switches to the physical Wi-Fi or Ethernet adapter. The bridge also limits its own resources. It opens at most 1,024 outgoing sockets, which are the endpoints of network connections, and 64 UDP sessions at the same time. A UDP session that accepts no data for 10 seconds is closed.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. Guest apps and kernel drivers"] --> B["2. Virtual interface (Wintun) and SOCKS5 bridge in the guest"]
    B --> C["3. One HvSocket channel for all connections"]
    C --> D["4. VPN bridge on the host: address checks, DNS, kill switch"]
    D --> E["5. Outgoing connections through the chosen VPN adapter"]
```

Figure 2 shows the path of network traffic in a VPN Tunnel sandbox:

1. Guest apps, Windows services, and kernel drivers use IPv4, IPv6, TCP, UDP, and DNS as usual. No app needs proxy settings.
2. The virtual interface passes IP packets to the SOCKS5 bridge in the guest. The bridge connects to the guest agent, which accepts only the authorized process.
3. One HvSocket channel with `SVA1` authentication carries up to 512 TCP connections and UDP sessions. Frames with 9-byte headers, limited queues, and the handling of half-closed connections keep the transfer reliable.
4. The VPN bridge on the host blocks forbidden addresses and hides the host address in SOCKS5 replies. It forwards DNS requests from the virtual gateway and keeps each request in its list for 60 seconds. It also checks the format of direct DNS requests, and it stops all traffic when the VPN adapter changes.
5. Each allowed connection is tied to the chosen VPN adapter by its interface number and its local address. The traffic never falls back to a physical adapter.

### 2.4 The host's own connections

The modes above govern the traffic of sandboxes. Sandvisor itself also uses the network now and then. It looks for updates, loads the catalog of the Software Store, and contacts an AI model if the user has connected one. Some networks allow such connections only through a proxy[^proxy], a server that forwards requests on behalf of other computers.

Each user can choose how these connections are made: through the proxy configured in Windows, through a proxy of their own, or directly. The choice never affects traffic inside a sandbox. Two rules keep it from becoming a security problem. Proxy addresses that contain a user name or password are rejected, so that no credential ends up in a settings file. An administrator must approve a proxy that may be another computer on the private network. Otherwise, the privileged background service would open connections there on behalf of any user. If the Windows proxy configuration is invalid, the service makes no connection and does not fall back to a direct one.

## 3. File exchange between host and guest

Files enter a sandbox for different purposes, and each purpose needs its own method. An unknown program should be examined as a separate copy on the disk of the sandbox, so that the original on the host stays unchanged. A large video or a source archive is better read directly from the host without copying, and the other files in the same folder should stay hidden. Results from a sandbox sometimes have to be written to a folder on the host, which requires the user's confirmation. The following sections explain the three methods.

### 3.1 Isolated copy and the check of file identity

Isolated copy is the default method for single files. When a user opens a file in a sandbox or copies it there, the background service reads the file on the host. The service has system rights and could read almost any file. For this task it temporarily takes on the identity of the user, which Windows calls impersonation[^impersonation]. It can then read only what the NTFS permissions of that user allow.

The service checks the path before it reads any data. It rejects control characters, network shares (`UNC` paths), device paths, and NTFS Alternate Data Streams (ADS)[^ads]. A path can also contain a redirection, which NTFS stores as a Reparse Point[^reparsepoint]. Examples are symbolic links, directory junctions, and mount points. A harmless path could lead to a protected file in this way. The service therefore opens the entry itself without following a redirection. It accepts only a regular file and rejects links, junctions, and mount points.

Cloud storage needs one more step. With OneDrive Files On-Demand, a file on the disk can be a placeholder. Windows downloads its content only when a program opens the file. When the service finds a valid placeholder, it opens the file a second time in the normal way, which starts the download. An attacker could try to replace the placeholder with a symbolic link between the two steps. The service therefore keeps the first handle open. A handle is the reference that Windows gives a program for an open file. After the second opening, the service confirms that no forbidden redirection has appeared. It also compares the volume serial number and the file number of both handles and reads the content only if they match. The content travels over HvSocket with `SVA1` authentication to the disk of the sandbox. The copy disappears when a temporary sandbox closes.

### 3.2 Folder sharing through Plan 9

Folders are shared through a file server that is built into HCS. It uses the Plan 9[^plan9] protocol (`9P2000.L`) over HvSocket, for read-only and read-write access. Sharing therefore opens no network port, and it also works in the Offline and VPN Tunnel modes.

A shared folder is connected after the sandbox has started. The background service first makes a restricted copy of the user's access token. An access token is the Windows record of a user's identity, groups, and privileges. The copy keeps the Security Identifiers (SIDs)[^sid] of the user and the groups, so the normal NTFS permissions apply. It no longer contains dangerous privileges, such as creating symbolic links or the backup and restore rights that bypass file permissions. The file server uses this restricted copy to open the folder.

Some folders must not be shared, so Sandvisor checks every path first. Copying and sharing are both blocked for the root of the system drive, for `%SystemRoot%` and everything in it, and for the `ProgramData` and `Users` folders themselves. Sandvisor's own data and update folders are blocked too, together with everything in them and every folder above them. A shared parent folder would otherwise expose them. Read-write sharing is also blocked for the user profile folder itself, the `Program Files` folders, and everything in `ProgramData`.

A read-only folder is connected without a prompt, even if it is the root of a drive other than the system drive. A read-write folder requires the user's confirmation, and a stronger warning appears if it is the root of such a drive. Single files can never be shared with write access. Users can also add a folder to a running sandbox for the current session only. They can remove a read-only folder with one click and a read-write folder after a confirmation.

Windows has no built-in Plan 9 client for the guest. Sandvisor therefore adds the WinFsp[^winfsp] component to each software template before the template starts for the first time, and checks it against its SHA-256 checksum. A folder that WinFsp connects in the usual way has no standard Windows volume path. This causes a problem for installers in the shared folder. The Application Information Service (`AppInfo`)[^appinfo] checks the path and signature of a program before it shows a User Account Control (UAC)[^uac] prompt. It rejects a program without a standard path. The guest agent therefore registers each shared folder with the Windows Mount Manager[^mountmgr], which assigns a standard volume path. Installers in shared folders can then request administrator rights as usual.

### 3.3 Read-only access to individual files

The file server in HCS always shares whole folders. If a user wanted to open only one document or video, the sandbox would also see every other file in that folder. The background service therefore runs a read-only file server of its own for individual files. It uses the same `9P2000.L` protocol over HvSocket with `SVA1` authentication. The guest reads the files directly from the host without copying them, and it sees only the files that the user selected.

The server checks each connection before the `SVA1` authentication completes. The connection must come from the virtual machine of the right sandbox, and connections from the host itself are rejected. The server opens each selected file once, with the identity of the user and with the same checks as for an isolated copy. It then shows the files in a virtual read-only folder. One sandbox can have at most 32 connections at the same time. Each connection can use 1,024 file identifiers (FIDs), which are references to files, and messages between 4 KiB and 1 MiB. The server answers every request that would change something with the error `EROFS` (read-only file system). This applies to creating files and folders, writing, changing attributes, renaming, and deleting.

Table 2: File delivery and device redirection channels

| Channel | How it works | Works offline | Protection and default setting |
| :--- | :--- | :--- | :--- |
| Isolated copy of files or folders | The service reads the source with the identity of the user, follows no links, and checks the identity of cloud files. The data travels over HvSocket with `SVA1` authentication to the disk of the sandbox. | Yes | Default for single files. The originals on the host stay unchanged. Copies disappear together with a temporary sandbox. |
| Read-only access to one or more files | A read-only `9P2000.L` server on the host keeps the selected files open and offers them over HvSocket with `SVA1` authentication. It answers every change with `EROFS`. | Yes | Files are read without copying. Only the selected files are visible, and other files in the folder stay hidden. |
| Shared folders and temporary folder connections | The Plan 9 server in HCS offers the folder over HvSocket with a restricted copy of the user's access token. In the guest, WinFsp and the Mount Manager provide the folder with a standard path. | Yes | Folders are read-only by default and need no prompt, even for the root of a drive other than the system drive. Protected folders are blocked. Read-write access requires confirmation, with a stronger warning for the root of such a drive. |
| Clipboard | The clipboard channel of the Remote Desktop Protocol (RDP)[^rdp]. The guest also enforces the permitted direction. | Yes | Set for each sandbox: off, only from host to sandbox, or in both directions. |
| Sound, microphone, and devices | The device channels of RDP. Every device type that is not needed is turned off individually. | Yes | Sound output is on by default. Microphone, printers, and COM ports stay off until the user enables them for a sandbox. |

Previous: [Chapter 3: RAIL display, startup latency, and GPU-PV](03-rail-latency-standby-and-gpupv.md) | Index: [Architecture Index](README.md) | Next: [Chapter 5: Zero-trust behavior telemetry and host-side forensics](05-zero-trust-telemetry-and-forensics.md)

## Terminology notes

[^proxy]: A proxy is a server that receives network requests from other computers and forwards them to their destination. Organizations use proxies to control or record outgoing connections.

[^nat]: NAT (Network Address Translation) lets virtual machines reach the internet through the network connection of the host. It replaces their private addresses with the address of the host.
[^wfp]: WFP (Windows Filtering Platform) is the network filter built into the Windows kernel. It allows or blocks packets and can report the packets it has blocked.
[^hcn]: HCN (Host Compute Network) is the Windows interface that manages virtual switches, virtual network adapters, and NAT networks for virtual machines.
[^vfp]: VFP (Virtual Filtering Platform) is the packet filter inside the Hyper-V virtual switch. It applies access rules at the port of each virtual machine.
[^acl]: An ACL (Access Control List) is a set of rules that states who may access a file, a network address, or another resource.
[^cidr]: CIDR (Classless Inter-Domain Routing) is a short way to write an address range. In `172.28.0.0/20`, the number after the slash states how many leading bits are the same for all addresses in the range.
[^ula]: ULA (Unique Local Address, `fc00::/7`) is the IPv6 address range for private networks. It corresponds to the private IPv4 addresses of RFC 1918.
[^nat64]: NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`) uses IPv6 addresses that contain an IPv4 address. Blocking them prevents a guest from using IPv6 to reach blocked IPv4 addresses.
[^ics]: ICS (Internet Connection Sharing) is the Windows service that provides DNS and DHCP to NAT networks of Hyper-V.
[^ale]: ALE (Application Layer Enforcement) is the part of WFP that decides whether a connection may be established.
[^rfc1918]: RFC 1918 defines the three private IPv4 address ranges (`10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`) for home and company networks.
[^cgnat]: CGNAT (Carrier-Grade NAT, `100.64.0.0/10`) is a shared IPv4 address range. Internet providers use it, and so do VPN services such as Tailscale.
[^rfc2544]: RFC 2544 reserves `198.18.0.0/15` for network performance tests. Proxy programs such as Clash and Mihomo often use this range for their placeholder addresses.
[^tun]: TUN is a virtual network adapter that carries IP packets directly, without Ethernet frames. WireGuard, Clash, Mihomo, Tailscale, OpenVPN, and other VPN programs use one.
[^hvsocket]: HvSocket (Hyper-V Socket) is a direct connection between the host and a virtual machine. It needs no network adapter or IP address.
[^hcs]: HCS (Host Compute System) is the Windows interface for creating and managing virtual machines.
[^wintun]: Wintun is a signed driver from WireGuard LLC that provides a TUN adapter. Sandvisor uses it in the guest for the VPN Tunnel mode.
[^socks5]: SOCKS5 (RFC 1928) is a widely used proxy protocol. Inside the VPN tunnel, it carries connection requests, TCP data, and UDP data packed into TCP connections.
[^sva1]: `SVA1` is the authentication method of Sandvisor for HvSocket channels. Both sides prove with HMAC-SHA256 that they know a random 256-bit key, which is created for each start of the virtual machine before user software runs.
[^rfc1035]: RFC 1035 is the internet standard that defines the format of DNS requests and replies.
[^impersonation]: Impersonation is a Windows feature that lets a service act with the rights of the calling user for a limited time. File access then follows the permissions of that user.
[^ads]: An Alternate Data Stream (ADS) is additional content that NTFS can attach to a file under a second name, written as `file.txt:stream`. It is not visible in File Explorer.
[^reparsepoint]: An NTFS Reparse Point is a mark on a file or folder that makes Windows handle the opening differently. Symbolic links, directory junctions, mount points, and cloud placeholders use it.
[^plan9]: Plan 9 (9P) is a file sharing protocol. Sandvisor uses its version `9P2000.L` to offer host files to a virtual machine without opening a network port.
[^sid]: SID (Security Identifier) is the unique number that Windows assigns to each user and group.
[^winfsp]: WinFsp is a signed component that lets a normal program provide a folder or drive to Windows. The guest agent uses it to show shared folders.
[^appinfo]: AppInfo (Application Information Service) is the Windows service that handles requests for administrator rights. It checks the path and signature of the program first.
[^uac]: UAC (User Account Control) is the Windows permission prompt. Windows asks the user before a program receives administrator rights.
[^mountmgr]: The Windows Mount Manager keeps the standard path of each disk volume.
[^rdp]: RDP (Remote Desktop Protocol) is the Microsoft protocol that carries screen images, keyboard, mouse, sound, and the clipboard. Sandvisor uses it over an authenticated HvSocket connection.
