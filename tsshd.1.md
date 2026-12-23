%TSSHD(1)
% Lonny Wong
% December 24, 2026

# NAME

tsshd A UDP-based SSH server with seamless roaming and auto-reconnect

# SYNOPSIS

| **tsshd** [-h|--help|-v|-V] [**\--attach** *pid*] [**\--attachable**]
|       [**\--connect-timeout** *T*] [**\--debug**] [**\--list**] [**\--ipv4**] [**\--ipv6**] [**\--kcp**]
|       [**\--mtu** *N*] [**\--port** *LOW*-*HIGH*] [**\--socket**] [**\--tcp**] [**\--view** *PID*.*SID*]
|       [--] [user@]host [command...]

# DESCRIPTION

**tsshd** supports seamless roaming across networks and IP changes, and works well on high-latency links such as cellular connections and unstable Wi-Fi.

**tsshd** is inspired by 'mosh', and `tsshd` works like `mosh-server`, while `tssh --udp` works like `mosh`. 

**tsshd** aims to be fully compatible with OpenSSH while providing additional capabilities:

- Survives sleep, wake, and temporary network loss.
- Roams seamlessly across networks and IP changes.
- Supports UDP port forwarding (Local and Remote).

# OPTIONS

**-h**, **\--help**
:	show this help message and exit

**-v**
:	show short version number and exit

**-V**
:	show detailed version info and exit

**\--attach** *PID*
:	Attach to tsshd session specified by PID

**\--attachable**
:	Allow another client to attach to server

**\--connect-timeout** *T*
:	The timeout for tssh connecting to tsshd

**\--debug**
:	Send debugging messages to the client

**\--ipv4**
:	UDP only listens on IPv4, ignoring IPv6

**\--ipv6**
:	UDP only listens on IPv6, ignoring IPv4

**\--kcp**
:	KCP protocol (default is QUIC protocol)

**\--list**
:	List all tsshd sessions for current user

**\--mtu** *N*
:	Sets the Maximum Transmission Unit (MTU)

**\--port** *LOW*-*HIGH*
:	UDP port range that the tsshd listens on

**\--socket**
:	Listen on a socket to allow reattachment

**\--tcp**
:	Use UDP-over-TCP to bypass UDP blocking

**\--view** *PID*.*SID*
:	Print the screen contents of the session

# FILES

`$XDG_CONFIG_HOME/tsshd/sshd_config`
:	tsshd config file;  tsshd prefers it over the OpenSSH config, even if it is empty.

# SEE ALSO

`tssh`(1), `ssh`(1), `mosh`(1)

The README.md file distributed with tsshd contains the full documentation.
