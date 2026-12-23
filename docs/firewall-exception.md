# Using a tunnel next to a VPN with a firewall, such as NordVPN

NordVPN's firewall blocks all traffic except through its own tunnel, and allows DNS only through it. Your tunnel then completes its handshake, but everything it carries is dropped, DNS included. To fix this, add an exception to NordVPN's firewall: a few rules that allow the traffic between your Mac and your organization's networks.

> [!WARNING]
> These instructions are for advanced users. NordVPN and similar VPNs allow traffic only through their own tunnel. If you follow the instructions on this page, you will also allow traffic outside that tunnel, to the IP addresses you specify. If you specify the wrong addresses, some of your traffic can go over the internet without the protection of any VPN. If your work or your safety depends on that protection, continue only if you are sure which addresses to specify. Step 1 explains which ones, and why.

You write the rules in a text file. The script [`firewall-exception.sh`](../Scripts/firewall-exception.sh) installs them, and loads them again at every start of the Mac.

This page assumes that the tunnel is already configured as described in ["Split tunnel and split DNS"](../README.md#split-tunnel-and-split-dns).

## 1. Write the rules

Suppose that your tunnel has this configuration (the other lines do not matter here):

```
[Interface]
Address = 192.0.2.15/24

[Peer]
AllowedIPs = 192.0.2.0/24, 198.51.100.0/24
```

Create a text file named `old-vpn-app-pf.conf` in any folder, for example your home folder, with this content:

```
# The address of your Mac in your organization's VPN:
# Address in the configuration, without the mask
my_vpn_address = "192.0.2.15"

# The networks of your organization:
# AllowedIPs in the configuration
vpn_networks = "{ 192.0.2.0/24, 198.51.100.0/24 }"

# Allow connections from your Mac to these networks
pass out quick inet from $my_vpn_address to $vpn_networks keep state

# Allow connections from these networks to your Mac
pass in quick inet from $vpn_networks to $my_vpn_address keep state
```

Replace the addresses with the ones in your tunnel's configuration, and leave the two `pass` lines as they are. The organization's DNS servers must be in one of the networks.

### Why the rules contain an address of your Mac

Your Mac has several addresses at the same time, one in each network it is connected to. For example:

| Address of your Mac | Network |
|---|---|
| `192.168.1.20` | your home network, through Wi-Fi |
| `10.100.0.2` | NordVPN |
| `192.0.2.15` | your organization's VPN, only while the tunnel is on |

When your Mac sends data, it normally uses the address of the network through which the data leaves. The first rule allows data *from* `192.0.2.15`, that is, data that leaves through your organization's tunnel.

This protects you if you forget to switch on the tunnel. Your Mac then does not have the address `192.0.2.15`, so the rules have no effect, and traffic to your organization goes through NordVPN, like all other traffic.

If you entered `192.168.1.20` instead, the first rule would allow data to your organization to leave directly through your Wi-Fi, without any VPN. The same happens with `any`, which stands for all addresses.

### Special cases

**Changing address.** With some VPNs, your Mac's address in the VPN changes with every session. In that case, enter the VPN's network instead of the address, for example `my_vpn_address = "192.0.2.0/24"`. Check that the address of your Mac in your home or office network is not in this range, for the reason explained above.

**IPv6.** The lines above are for IPv4 addresses only. If your tunnel also has an IPv6 address, add the same lines for IPv6, with `inet6` instead of `inet`:

```
my_vpn_address6 = "2001:db8:1::15"
vpn_networks6 = "{ 2001:db8:1::/64, 2001:db8:2::/48 }"
pass out quick inet6 from $my_vpn_address6 to $vpn_networks6 keep state
pass in quick inet6 from $vpn_networks6 to $my_vpn_address6 keep state
```

**Several tunnels.** If you use a second tunnel, keep the lines of the first one, and add four lines for the second one below them, in the same file. Give the address and the networks of the second tunnel their own names, for example `my_vpn_address_b` and `vpn_networks_b`:

```
# First tunnel
my_vpn_address = "192.0.2.15"
vpn_networks = "{ 192.0.2.0/24, 198.51.100.0/24 }"
pass out quick inet from $my_vpn_address to $vpn_networks keep state
pass in quick inet from $vpn_networks to $my_vpn_address keep state

# Second tunnel
my_vpn_address_b = "203.0.113.7"
vpn_networks_b = "{ 203.0.113.0/24 }"
pass out quick inet from $my_vpn_address_b to $vpn_networks_b keep state
pass in quick inet from $vpn_networks_b to $my_vpn_address_b keep state
```

A tunnel that runs inside another tunnel needs its own lines too.

## 2. Install the rules

Open Terminal, go to the folder with the file, download the script and run it:

```
cd ~
curl -fLO https://raw.githubusercontent.com/alberti42/The-Old-VPN-App/main/Scripts/firewall-exception.sh
sudo bash firewall-exception.sh install old-vpn-app-pf.conf
```

`sudo` asks for your password, because only an administrator can change the firewall. Read the script before you run it.

Then open a site of your organization. A connection opened before the rules were loaded stays blocked; open it again.

## Change, show or remove the rules

The script does not read the tunnel's configuration. When `Address` or `AllowedIPs` changes there, make the same change in `old-vpn-app-pf.conf`. After you change the file, run `install` again.

```
sudo bash firewall-exception.sh install old-vpn-app-pf.conf   # replace the rules
sudo bash firewall-exception.sh show                          # show the loaded rules
sudo bash firewall-exception.sh uninstall                     # remove everything the script installed
```

## What the script installs

| Path | Contents |
|---|---|
| `/Library/Application Support/io.alberti42.old-vpn-app.firewall-exception/` | Copies of the script and of your rules. Only root can change them, because macOS runs the script as root. |
| `/Library/LaunchDaemons/io.alberti42.old-vpn-app.firewall-exception.plist` | The launch daemon, which loads the rules at every start of the Mac |
| `/var/log/io.alberti42.old-vpn-app.firewall-exception.log` | Error messages of the daemon |

A launch daemon is a program that macOS runs by itself, as root. Loading the rules needs root, because only root can change the firewall.

## Without the script

To try the rules without installing anything, load them yourself. They stay until the next restart of the Mac:

```
sudo pfctl -a main/old-vpn-app -f old-vpn-app-pf.conf   # load
sudo pfctl -a main/old-vpn-app -sr                      # show
sudo pfctl -a main/old-vpn-app -F rules                 # remove
```

`pfctl` prints a warning that `-f` could flush the system's rules. The command replaces only the rules under the name `main/old-vpn-app`.

## How it works

- **Name.** NordVPN's ruleset evaluates the rules under `main/` first (`sudo pfctl -sr` shows `anchor "main/*"`), so the rules in `main/old-vpn-app` pass the traffic before NordVPN blocks it.
- **Scope.** The rules cover only traffic between the address or network you enter as `my_vpn_address` and the ones you enter as `vpn_networks`; NordVPN's protection of everything else stays.
- **Addresses instead of the interface.** The rules match the tunnel's address, since the tunnel's interface number changes at every connect.
- **Reconnects and restarts.** The rules survive a reconnect of NordVPN, and the launch daemon loads them again at the start of the Mac (both tested on 2026-12-23).
- **Other VPNs.** Another VPN with a firewall may use other anchors: look at `sudo pfctl -sr` while it is connected. If it does not show `anchor "main/*"`, these rules have no effect.
