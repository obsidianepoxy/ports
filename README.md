# ports

What is listening on this machine — read straight from `/proc`, no dependencies.

```
cc -O2 -o ports ports.c
./ports          # listening TCP sockets, with the process that owns them
./ports -u       # also UDP
./ports -a       # also sockets that are connected, not just listening
```

```
PORT  PROTO  ADDRESS                STATE   PID     PROCESS
8080  tcp4   0.0.0.0                LISTEN  5274    python3
```

## How it works

It reads `/proc/net/tcp` and `/proc/net/tcp6`, keeps the sockets in state `0A` (LISTEN), and for
each one walks `/proc/<pid>/fd` looking for a symlink to `socket:[inode]`. That gives the pid, and
`/proc/<pid>/comm` gives the process name.

No netlink, no libpcap, no `ss` — just procfs. Works on Linux. On a machine where a socket belongs
to another user the owner comes back as `?` (that is the kernel refusing to show the link, not a
bug).

## License

MIT
