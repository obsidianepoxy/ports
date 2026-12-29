/*
 * ports — what is listening on this machine, from /proc.
 *
 *   cc -O2 -o ports ports.c
 *   ./ports            listening TCP sockets, with the process that owns them
 *   ./ports -u         also UDP
 *   ./ports -a         also sockets that are connected but not listening
 *
 * No dependencies: it reads /proc/net/tcp, /proc/net/tcp6 and the fd links of
 * every process to find out whose socket it is.
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_SOCKS 4096

struct sock {
    int proto;          /* 4 or 6 */
    unsigned port;
    char addr[64];
    char state[3];
    unsigned long inode;
    char proc[64];
    int pid;
};

static struct sock socks[MAX_SOCKS];
static int nsocks = 0;

static int is_hex(const char *s) {
    for (; *s; s++) if (!isxdigit((unsigned char)*s)) return 0;
    return 1;
}

/* find the pid + name that owns this socket inode */
static int owner(unsigned long inode, char *name, size_t namesz) {
    DIR *pdir = opendir("/proc");
    if (!pdir) return -1;
    struct dirent *pe;
    int found = -1;

    while ((pe = readdir(pdir))) {
        if (!isdigit((unsigned char)pe->d_name[0])) continue;
        char fdpath[256];
        snprintf(fdpath, sizeof fdpath, "/proc/%s/fd", pe->d_name);
        DIR *fdir = opendir(fdpath);
        if (!fdir) continue;

        struct dirent *fe;
        while ((fe = readdir(fdir))) {
            if (fe->d_name[0] == '.') continue;
            char link[256], target[256];
            snprintf(link, sizeof link, "/proc/%s/fd/%s", pe->d_name, fe->d_name);
            ssize_t n = readlink(link, target, sizeof target - 1);
            if (n <= 0) continue;
            target[n] = 0;
            if (strncmp(target, "socket:[", 8) != 0) continue;
            unsigned long ino = strtoul(target + 8, NULL, 10);
            if (ino != inode) continue;

            char comm[128];
            char cp[256];
            snprintf(cp, sizeof cp, "/proc/%s/comm", pe->d_name);
            FILE *f = fopen(cp, "r");
            if (f) {
                if (fgets(comm, sizeof comm, f)) {
                    char *nl = strchr(comm, '\n');
                    if (nl) *nl = 0;
                    snprintf(name, namesz, "%s", comm);
                }
                fclose(f);
            }
            found = atoi(pe->d_name);
            break;
        }
        closedir(fdir);
        if (found >= 0) break;
    }
    closedir(pdir);
    return found;
}

static void parse_net(const char *path, int proto) {
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[512];
    if (!fgets(line, sizeof line, f)) { fclose(f); return; }   /* header */

    while (fgets(line, sizeof line, f) && nsocks < MAX_SOCKS) {
        char local[128], rem[128], state[8];
        unsigned long inode;
        int lport, rport;

        /* sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode */
        if (sscanf(line, " %*d: %127[^ ] %127[^ ] %7s %*s %*s %*s %*d %*d %lu",
                   local, rem, state, &inode) != 4) continue;

        char *colon = strrchr(local, ':');
        if (!colon) continue;
        lport = (int)strtol(colon + 1, NULL, 16);

        struct sock *s = &socks[nsocks];
        memset(s, 0, sizeof *s);
        s->proto = proto;
        s->port = (unsigned)lport;
        snprintf(s->state, sizeof s->state, "%s", state);
        s->inode = inode;

        /* the address: 0100007F -> 127.0.0.1 (little endian words) */
        size_t alen = (size_t)(colon - local);
        local[alen] = 0;
        if (proto == 4 && alen == 8 && is_hex(local)) {
            unsigned v = (unsigned)strtoul(local, NULL, 16);
            snprintf(s->addr, sizeof s->addr, "%u.%u.%u.%u",
                     v & 255, (v >> 8) & 255, (v >> 16) & 255, (v >> 24) & 255);
        } else if (proto == 6) {
            snprintf(s->addr, sizeof s->addr, "[ipv6]");
        } else {
            snprintf(s->addr, sizeof s->addr, "%s", local);
        }

        nsocks++;
    }
    fclose(f);
}

int main(int argc, char **argv) {
    int want_udp = 0, want_all = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-u")) want_udp = 1;
        else if (!strcmp(argv[i], "-a")) want_all = 1;
        else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            printf("usage: ports [-u] [-a]\n");
            printf("  -u   also UDP\n  -a   also sockets that are connected, not just listening\n");
            return 0;
        }
    }

    parse_net("/proc/net/tcp", 4);
    parse_net("/proc/net/tcp6", 6);
    if (want_udp) {
        parse_net("/proc/net/udp", 4);
        parse_net("/proc/net/udp6", 6);
    }

    printf("%-5s %-6s %-22s %-7s %-7s %s\n", "PORT", "PROTO", "ADDRESS", "STATE", "PID", "PROCESS");
    int shown = 0;
    for (int i = 0; i < nsocks; i++) {
        struct sock *s = &socks[i];
        int listening = !strcmp(s->state, "0A");
        if (!listening && !want_all) continue;

        s->pid = owner(s->inode, s->proc, sizeof s->proc);
        printf("%-5u %-6s %-22s %-7s %-7d %s\n",
               s->port,
               s->proto == 4 ? "tcp4" : "tcp6",
               s->addr,
               listening ? "LISTEN" : s->state,
               s->pid,
               s->proc[0] ? s->proc : "?");
        shown++;
    }

    if (!shown) printf("(nothing listening)\n");
    return 0;
}
