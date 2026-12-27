% TSSHD(1)
% Lonny Wong
% December 27, 2026

---
footer: tsshd
header: User Commands
---

# NAME

tsshd - A UDP-based SSH server with seamless roaming and auto-reconnect

# SYNOPSIS

**tsshd** [**-h**&nbsp;|&nbsp;**\--help**] [**-v**&nbsp;|&nbsp;**\--version**]
  [**-V**] [**\--attach**&nbsp;*PID*] [**\--attachable**]
  [**\--connect-timeout**&nbsp;*SECONDS*] [**\--debug**]
  [**\--list**] [**\--ipv4**] [**\--ipv6**] [**\--kcp**]
  [**\--mtu**&nbsp;*N*] [**\--port**&nbsp;*port-spec*]
  [**\--socket**] [**\--tcp**] [**\--view**&nbsp;*PID*.*SID*]

# DESCRIPTION

**tsshd** is the server component used by **tssh** in UDP mode. The **tssh** client starts **tsshd** through an SSH connection and then communicates with it over UDP.

Inspired by **mosh**(1), **tsshd** works like **mosh-server**(1), while `tssh --udp` works like **mosh**(1).

**tsshd** aims to remain compatible with OpenSSH while providing additional capabilities:

- Survives sleep, wake, and temporary network loss.
- Roams seamlessly across networks and IP changes.
- Supports UDP port forwarding, including local and remote forwarding.

# OPTIONS

**-h**, **\--help**
:   Show this help message and exit.

**-v**, **\--version**
:   Show the short version number and exit.

**-V**
:   Show detailed version information and exit.

**\--attach** *PID*
:   Attach to the **tsshd** session identified by *PID*.

**\--attachable**
:   Allow another client to attach to the server.

**\--connect-timeout** *SECONDS*
:   Set the timeout for the initial client connection, in seconds. The default is 10 seconds.

**\--debug**
:   Send debugging messages to the client.

**\--ipv4**
:   Use IPv4 only for the UDP listener, ignoring IPv6.

**\--ipv6**
:   Use IPv6 only for the UDP listener, ignoring IPv4.

**\--kcp**
:   Use the KCP protocol. The default protocol is QUIC.

**\--list**
:   List all **tsshd** sessions belonging to the current user.

**\--mtu** *N*
:   Set the Maximum Transmission Unit (MTU).

**\--port** *port-spec*
:   Specify the UDP ports on which **tsshd** listens. The value may contain comma-separated port numbers and port ranges, for example **6022,7022,8010-8020**.

**\--socket**
:   Listen on a socket to allow reattachment. This option takes effect only when **\--attachable** is also specified.

**\--tcp**
:   Use UDP-over-TCP to bypass networks that block UDP.

**\--view** *PID*.*SID*
:   Print the screen contents of the specified session.

# FILES

`$XDG_CONFIG_HOME/tsshd/sshd_config`
:   Per-user **tsshd** configuration file. If `XDG_CONFIG_HOME` is not set, the default path is `~/.config/tsshd/sshd_config`. When this file exists, **tsshd** uses it instead of the OpenSSH configuration file, even if it is empty.

# SEE ALSO

**tssh**(1), **ssh**(1), **mosh**(1), **mosh-server**(1)

The `README.md` file distributed with **tsshd** contains the full documentation.
