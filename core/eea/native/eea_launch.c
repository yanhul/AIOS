/* EEA trusted launcher, namespace init (PID 1) and probe. Design: PR #197 sections 5, 5.2, 5.3.
 *
 * argv[0] basename "eea-probe" -> probe mode (runs as candidate UID inside the sandbox).
 * Otherwise launcher mode:
 *   eea_launch --newroot DIR [--cgroup DIR] --ids UI:GI:UC:GC
 *              [--bind SRC:DST:ro|rw]... [--tmpfs DST:BYTES:MODE:OWNER(init|cand)]... [--symlink TARGET:LINK]...
 *              [--rlimit fsize|nofile|core=N]... [--env K=V]... [--chdir DIR] [--forbid PATH]...
 *              --probe-exe PATH -- CMD ARGS...
 *   --out-fd N --err-fd M: write ends for candidate stdout/stderr. stdin: control from Supervisor. stdout: reports.
 * Protocol (stdout lines): "CLONED <hostpid> <into_cgroup>", "MAPS_OK", "ROOT_READY", "PROBE <status> <len>\n<bytes>",
 *   "STARTED <nspid>", "END <exit|-> <signal|-> <survivors> <reaped> <stopped>", "INIT_EXIT <status>", "ERR <stage> <errno>".
 * Supervisor sends "GO\n" after verifying the probe, "STOP\n" to stop. Anything else / EOF -> kill.
 * The candidate never becomes PID 1; init is non-dumpable, runs as a different UID, installs no signal handlers.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/sched.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP 0x200000000ULL
#endif
#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#ifndef MOUNT_ATTR_RDONLY
#define MOUNT_ATTR_RDONLY 0x1
#define MOUNT_ATTR_NOSUID 0x2
#define MOUNT_ATTR_NODEV 0x4
#endif
#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif
struct eea_mount_attr { uint64_t attr_set, attr_clr, propagation, userns_fd; };

/* Candidate id inside the namespace. It must differ from the kernel overflowuid/overflowgid (65534):
 * host files whose owner is unmapped are shown as the overflow id, and a candidate running as that id
 * would see every such file as its own (stat-based ownership checks would pass for foreign files). */
#define CAND_NS_ID 1000
#define CAND_NS_ID_STR "1000"
#define MAXN 64
static char *newroot, *cgroup_dir, *chdir_to = "/", *probe_exe, *map_helper;
static unsigned long ui, gi, uc, gc;
static char *binds[MAXN], *tmpfss[MAXN], *symlinks[MAXN], *envs[MAXN + 1], *forbids[MAXN], *rlims[8];
static int nb, nt, ns, ne, nf, nr, out_fd = -1, err_fd = -1;
static char **cmd;

static void die_report(int fd, const char *stage) {
    dprintf(fd, "ERR %s %d\n", stage, errno);
    _exit(3);
}

static void mkdirs(const char *path, mode_t mode) {
    char buf[4096];
    snprintf(buf, sizeof buf, "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') { *p = 0; mkdir(buf, mode); *p = '/'; }
    }
    mkdir(buf, mode);
}

static int setattr(const char *path, uint64_t set, int recursive) {
    struct eea_mount_attr a = {set, 0, 0, 0};
    return (int)syscall(SYS_mount_setattr, AT_FDCWD, path, recursive ? AT_RECURSIVE : 0, &a, sizeof a);
}

static int drop_to_candidate(void) {
    if (setgroups(0, NULL)) return -1;
    if (setresgid(CAND_NS_ID, CAND_NS_ID, CAND_NS_ID)) return -1;
    if (setresuid(CAND_NS_ID, CAND_NS_ID, CAND_NS_ID)) return -1;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    return 0;
}

/* ------------------------------------------------------------------------------------------ probe */
static int probe_main(int argc, char **argv) {
    uid_t r, e, s; gid_t rg, eg, sg; struct stat st;
    getresuid(&r, &e, &s); getresgid(&rg, &eg, &sg);
    printf("ids %u %u %u %u %u %u groups %d dumpable_ok 1\n", r, e, s, rg, eg, sg, getgroups(0, NULL));
    printf("no_new_privs %d\n", prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    if (stat("/", &st) == 0) printf("root %lu %lu\n", (unsigned long)st.st_dev, (unsigned long)st.st_ino);
    if (stat("/proc/self/ns/pid", &st) == 0) printf("pidns %lu\n", (unsigned long)st.st_ino);
    if (stat("/proc/self/ns/net", &st) == 0) printf("netns %lu\n", (unsigned long)st.st_ino);
    if (stat("/proc/self/ns/mnt", &st) == 0) printf("mntns %lu\n", (unsigned long)st.st_ino);
    if (stat("/proc/self/ns/user", &st) == 0) printf("userns %lu\n", (unsigned long)st.st_ino);
    char lb[4096]; ssize_t n = readlink("/proc/1/exe", lb, sizeof lb - 1);
    printf("pid1_exe %s\n", n < 0 ? strerror(errno) : "READABLE");
    int memfd = open("/proc/1/mem", O_RDONLY);
    printf("pid1_mem %s\n", memfd < 0 ? strerror(errno) : "OPENED");
    if (memfd >= 0) close(memfd);
    printf("kill_pid1 %s\n", kill(1, SIGKILL) ? strerror(errno) : "SENT");
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        struct dirent *de; printf("fds");
        while ((de = readdir(d))) if (de->d_name[0] != '.' && atoi(de->d_name) != dirfd(d)) printf(" %s", de->d_name);
        printf("\n"); closedir(d);
    }
    d = opendir("/proc");
    if (d) {
        struct dirent *de; printf("procs");
        while ((de = readdir(d))) if (de->d_name[0] >= '1' && de->d_name[0] <= '9') printf(" %s", de->d_name);
        printf("\n"); closedir(d);
    }
    int sk = socket(AF_INET, SOCK_DGRAM, 0);
    FILE *nd = fopen("/proc/net/dev", "r");
    if (nd) {
        char line[512]; int ln = 0;
        while (fgets(line, sizeof line, nd)) {
            if (++ln <= 2) continue;
            char *c = strchr(line, ':'); if (!c) continue; *c = 0;
            char *nm = line; while (*nm == ' ') nm++;
            struct ifreq ifr; memset(&ifr, 0, sizeof ifr); size_t nl = strnlen(nm, IFNAMSIZ - 1); memcpy(ifr.ifr_name, nm, nl);
            int up = (sk >= 0 && ioctl(sk, SIOCGIFFLAGS, &ifr) == 0) ? !!(ifr.ifr_flags & IFF_UP) : -1;
            printf("netif %s %d\n", nm, up);
        }
        fclose(nd);
    }
    if (sk >= 0) close(sk);
    for (int i = 1; i < argc; i++) {
        if (stat(argv[i], &st) == 0) printf("forbid_visible %lu %lu %s\n", (unsigned long)st.st_dev, (unsigned long)st.st_ino, argv[i]);
        else printf("forbid_absent %s\n", argv[i]);
    }
    printf("mountinfo-begin\n"); fflush(stdout);
    int mi = open("/proc/self/mountinfo", O_RDONLY);
    char buf[8192];
    while (mi >= 0 && (n = read(mi, buf, sizeof buf)) > 0) fwrite(buf, 1, n, stdout);
    printf("mountinfo-end\n");
    return 0;
}

/* ------------------------------------------------------------------------------------------- init */
static int count_others(void) {
    DIR *d = opendir("/proc"); int c = 0; struct dirent *de;
    if (!d) return -1;
    while ((de = readdir(d))) { int p = atoi(de->d_name); if (p > 1) c++; }
    closedir(d);
    return c;
}

static int readline_fd(int fd, char *buf, size_t cap) {
    size_t i = 0;
    while (i + 1 < cap) {
        ssize_t n = read(fd, buf + i, 1);
        if (n <= 0) return -1;
        if (buf[i] == '\n') { buf[i] = 0; return (int)i; }
        i++;
    }
    return -1;
}

static void init_main(int gate, int ctl_in, int out) {
    char c;
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (read(gate, &c, 1) != 1) _exit(1);  /* maps incomplete: do nothing */
    close(gate);
    if (setgroups(0, NULL) || setresgid(0, 0, 0) || setresuid(0, 0, 0)) die_report(out, "ns_ids");
    if (sethostname("eea", 3)) die_report(out, "hostname");
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) die_report(out, "make_private");
    if (mount("eea-root", newroot, "tmpfs", MS_NOSUID | MS_NODEV, "size=16m,mode=0755")) die_report(out, "root_tmpfs");
    char t[4096];
    for (int i = 0; i < nb; i++) {
        char *spec = strdup(binds[i]), *src = strtok(spec, ":"), *dst = strtok(NULL, ":"), *mode = strtok(NULL, ":");
        struct stat st;
        if (!src || !dst || !mode || stat(src, &st)) die_report(out, "bind_spec");
        snprintf(t, sizeof t, "%s%s", newroot, dst);
        if (S_ISDIR(st.st_mode)) mkdirs(t, 0755);
        else { char d2[4096]; snprintf(d2, sizeof d2, "%s", t); *strrchr(d2, '/') = 0; mkdirs(d2, 0755);
               int f = open(t, O_CREAT | O_WRONLY, 0644); if (f >= 0) close(f); }
        if (mount(src, t, NULL, MS_BIND | MS_REC, NULL)) die_report(out, "bind");
        uint64_t a = MOUNT_ATTR_NOSUID | (strcmp(mode, "ro") == 0 ? MOUNT_ATTR_RDONLY : 0);
        if (setattr(t, a, 1)) die_report(out, "bind_ro");
        free(spec);
    }
    for (int i = 0; i < nt; i++) {
        char *spec = strdup(tmpfss[i]), *dst = strtok(spec, ":"), *size = strtok(NULL, ":"), *mode = strtok(NULL, ":"),
             *own = strtok(NULL, ":"), opts[128];
        if (!dst || !size || !mode || !own) die_report(out, "tmpfs_spec");
        int id = strcmp(own, "cand") == 0 ? CAND_NS_ID : 0;
        snprintf(t, sizeof t, "%s%s", newroot, dst); mkdirs(t, 0755);
        snprintf(opts, sizeof opts, "size=%s,mode=%s,uid=%d,gid=%d", size, mode, id, id);
        if (mount("eea-tmp", t, "tmpfs", MS_NOSUID | MS_NODEV, opts)) die_report(out, "tmpfs");
        free(spec);
    }
    for (int i = 0; i < ns; i++) {
        char *spec = strdup(symlinks[i]), *tgt = strtok(spec, ":"), *lnk = strtok(NULL, ":");
        snprintf(t, sizeof t, "%s%s", newroot, lnk);
        if (!tgt || !lnk || symlink(tgt, t)) die_report(out, "symlink");
        free(spec);
    }
    snprintf(t, sizeof t, "%s/dev", newroot); mkdirs(t, 0755);
    if (mount("eea-dev", t, "tmpfs", MS_NOSUID | MS_NOEXEC, "size=64k,mode=0755")) die_report(out, "dev_tmpfs");
    const char *devs[] = {"null", "zero", "urandom"};
    for (int i = 0; i < 3; i++) {
        char hp[64], np[4096]; snprintf(hp, sizeof hp, "/dev/%s", devs[i]); snprintf(np, sizeof np, "%s/dev/%s", newroot, devs[i]);
        int f = open(np, O_CREAT | O_WRONLY, 0666); if (f >= 0) close(f);
        if (mount(hp, np, NULL, MS_BIND, NULL)) die_report(out, "dev_bind");
    }
    snprintf(t, sizeof t, "%s/proc", newroot); mkdirs(t, 0555);
    if (mount("proc", t, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL)) die_report(out, "proc");
    snprintf(t, sizeof t, "%s/.oldroot", newroot); mkdirs(t, 0700);
    if (chdir(newroot)) die_report(out, "chdir_newroot");
    if (syscall(SYS_pivot_root, ".", ".oldroot")) die_report(out, "pivot_root");
    if (chdir("/")) die_report(out, "chdir_root");
    if (umount2("/.oldroot", MNT_DETACH)) die_report(out, "umount_oldroot");
    if (rmdir("/.oldroot")) die_report(out, "rmdir_oldroot");
    if (setattr("/", MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV, 0)) die_report(out, "root_ro");
    if (prctl(PR_SET_DUMPABLE, 0)) die_report(out, "nondumpable");
    dprintf(out, "ROOT_READY\n");

    /* probe: trusted binary, candidate UID, sees what the candidate would see */
    int pp[2]; if (pipe2(pp, O_CLOEXEC)) die_report(out, "probe_pipe");
    pid_t probe = fork();
    if (probe == 0) {
        int dn = open("/dev/null", O_RDWR);
        dup2(dn, 0); dup2(pp[1], 1); dup2(dn, 2);
        if (drop_to_candidate()) _exit(120);
        syscall(SYS_close_range, 3, ~0U, 0);
        char *pargv[MAXN + 2]; pargv[0] = "eea-probe";
        for (int i = 0; i < nf; i++) pargv[i + 1] = forbids[i];
        pargv[nf + 1] = NULL;
        char *penv[] = {NULL};
        execve(probe_exe, pargv, penv);
        _exit(127);
    }
    close(pp[1]);
    static char pbuf[1 << 20]; size_t pl = 0; ssize_t n;
    while (pl < sizeof pbuf && (n = read(pp[0], pbuf + pl, sizeof pbuf - pl)) > 0) pl += n;
    close(pp[0]);
    int pst = 0; waitpid(probe, &pst, 0);
    dprintf(out, "PROBE %d %zu\n", pst, pl);
    if (write(out, pbuf, pl) != (ssize_t)pl) _exit(4);
    char line[64];
    if (readline_fd(ctl_in, line, sizeof line) < 0 || strcmp(line, "GO") != 0) {
        kill(-1, SIGKILL); _exit(5);  /* no explicit go: no candidate code */
    }
    pid_t main_pid = fork();
    if (main_pid == 0) {
        int dn = open("/dev/null", O_RDONLY);
        setsid();
        dup2(dn, 0); dup2(out_fd, 1); dup2(err_fd, 2);
        if (drop_to_candidate()) _exit(121);
        for (int i = 0; i < nr; i++) {
            char *k = strdup(rlims[i]), *v = strchr(k, '='); *v++ = 0;
            int res = strcmp(k, "fsize") == 0 ? RLIMIT_FSIZE : strcmp(k, "nofile") == 0 ? RLIMIT_NOFILE : RLIMIT_CORE;
            struct rlimit rl = {strtoull(v, NULL, 10), strtoull(v, NULL, 10)};
            if (setrlimit(res, &rl)) _exit(122);
        }
        syscall(SYS_close_range, 3, ~0U, 0);
        if (chdir(chdir_to)) _exit(123);
        envs[ne] = NULL;
        execve(cmd[0], cmd, envs);
        dprintf(2, "eea-init: exec %s failed: %s\n", cmd[0], strerror(errno));
        _exit(127);
    }
    close(out_fd); close(err_fd);
    dprintf(out, "STARTED %d\n", main_pid);
    int main_status = 0, main_done = 0, stopped = 0;
    struct pollfd pf = {ctl_in, POLLIN, 0};
    while (!main_done && !stopped) {
        int r = poll(&pf, 1, 20);
        if (r > 0) {
            if (readline_fd(ctl_in, line, sizeof line) < 0 || strcmp(line, "STOP") == 0) stopped = 1;
        }
        pid_t w;
        while ((w = waitpid(-1, &pst, WNOHANG)) > 0) if (w == main_pid) { main_status = pst; main_done = 1; }
    }
    int survivors = count_others();
    kill(-1, SIGKILL);
    int reaped = 0; pid_t w;
    while ((w = waitpid(-1, &pst, 0)) > 0) { reaped++; if (w == main_pid && !main_done) { main_status = pst; main_done = 1; } }
    char es[16] = "-", sg[16] = "-";
    if (main_done && WIFEXITED(main_status)) snprintf(es, sizeof es, "%d", WEXITSTATUS(main_status));
    if (main_done && WIFSIGNALED(main_status)) snprintf(sg, sizeof sg, "%d", WTERMSIG(main_status));
    dprintf(out, "END %s %s %d %d %d\n", es, sg, survivors, reaped, stopped);
    _exit(0);
}

/* --------------------------------------------------------------------------------------- launcher */
static int write_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY | O_CLOEXEC); if (fd < 0) return -1;
    ssize_t n = write(fd, data, strlen(data)); close(fd);
    return n == (ssize_t)strlen(data) ? 0 : -1;
}

static int read_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1); close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return (int)n;
}

/* Rootless path: setuid helpers from shadow write the maps; they check the caller's subuid/subgid range. */
static int run_map_helper(const char *prog, long pid, unsigned long inner_outer[4]) {
    char p[32], a[4][32];
    snprintf(p, sizeof p, "%ld", pid);
    snprintf(a[0], 32, "%lu", inner_outer[0]); snprintf(a[1], 32, "%lu", inner_outer[1]);
    snprintf(a[2], 32, "%lu", inner_outer[2]); snprintf(a[3], 32, "%lu", inner_outer[3]);
    pid_t h = fork();
    if (h < 0) return -1;
    if (h == 0) {
        char *av[] = {(char *)prog, p, "0", a[0], "1", CAND_NS_ID_STR, a[2], "1", NULL};
        char *ev[] = {NULL};
        int dn = open("/dev/null", O_RDWR); dup2(dn, 0); dup2(dn, 1);
        execve(prog, av, ev);
        _exit(127);
    }
    int st = 0;
    if (waitpid(h, &st, 0) < 0) return -1;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *base = strrchr(argv[0], '/'); base = base ? base + 1 : argv[0];
    if (strcmp(base, "eea-probe") == 0) return probe_main(argc, argv);
    int i = 1;
    for (; i < argc; i++) {
        char *a = argv[i];
        if (strcmp(a, "--") == 0) { i++; break; }
        if (i + 1 >= argc) { fprintf(stderr, "missing value for %s\n", a); return 2; }
        char *v = argv[++i];
        if (!strcmp(a, "--newroot")) newroot = v;
        else if (!strcmp(a, "--cgroup")) cgroup_dir = v;
        else if (!strcmp(a, "--ids")) { if (sscanf(v, "%lu:%lu:%lu:%lu", &ui, &gi, &uc, &gc) != 4) return 2; }
        else if (!strcmp(a, "--bind") && nb < MAXN) binds[nb++] = v;
        else if (!strcmp(a, "--tmpfs") && nt < MAXN) tmpfss[nt++] = v;
        else if (!strcmp(a, "--symlink") && ns < MAXN) symlinks[ns++] = v;
        else if (!strcmp(a, "--rlimit") && nr < 8) rlims[nr++] = v;
        else if (!strcmp(a, "--env") && ne < MAXN) envs[ne++] = v;
        else if (!strcmp(a, "--forbid") && nf < MAXN) forbids[nf++] = v;
        else if (!strcmp(a, "--chdir")) chdir_to = v;
        else if (!strcmp(a, "--out-fd")) out_fd = atoi(v);
        else if (!strcmp(a, "--err-fd")) err_fd = atoi(v);
        else if (!strcmp(a, "--probe-exe")) probe_exe = v;
        else if (!strcmp(a, "--map-helper")) map_helper = v;
        else { fprintf(stderr, "bad arg %s\n", a); return 2; }
    }
    if (i >= argc || !newroot || !probe_exe || !ui || !gi || !uc || !gc) { fprintf(stderr, "usage\n"); return 2; }
    cmd = &argv[i];
    if (out_fd < 3 || err_fd < 3 || fcntl(out_fd, F_GETFD) < 0 || fcntl(err_fd, F_GETFD) < 0) { fprintf(stderr, "out/err fds required\n"); return 2; }
    setvbuf(stdout, NULL, _IONBF, 0);
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    int gate[2], cin[2], cout[2];
    if (pipe2(gate, O_CLOEXEC) || pipe2(cin, O_CLOEXEC) || pipe2(cout, O_CLOEXEC)) die_report(1, "pipes");
    int cgfd = -1;
    if (cgroup_dir && (cgfd = open(cgroup_dir, O_DIRECTORY | O_PATH | O_CLOEXEC)) < 0) die_report(1, "cgroup_open");
    struct clone_args ca; memset(&ca, 0, sizeof ca);
    ca.flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP;
    if (cgfd >= 0) { ca.flags |= CLONE_INTO_CGROUP; ca.cgroup = (uint64_t)cgfd; }
    ca.exit_signal = SIGCHLD;
    long pid = syscall(SYS_clone3, &ca, sizeof ca);
    if (pid < 0) die_report(1, "clone3");
    if (pid == 0) {
        close(gate[1]); close(cin[1]); close(cout[0]);
        /* cloexec pipes must survive in init but never reach children: init's children close_range(3..) */
        init_main(gate[0], cin[0], cout[1]);
    }
    close(gate[0]); close(cin[0]); close(cout[1]); close(out_fd); close(err_fd);
    printf("CLONED %ld %d\n", pid, cgfd >= 0);
    char p[64], m[256], rb[256];
    if (map_helper) {
        unsigned long g[4] = {gi, 0, gc, 0}, u[4] = {ui, 0, uc, 0};
        if (strcmp(map_helper, "newuidmap") != 0) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); die_report(1, "map_helper_name"); }
        if (run_map_helper("/usr/bin/newgidmap", pid, g)) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); die_report(1, "newgidmap"); }
        if (run_map_helper("/usr/bin/newuidmap", pid, u)) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); die_report(1, "newuidmap"); }
    } else {
        snprintf(p, sizeof p, "/proc/%ld/gid_map", pid);
        snprintf(m, sizeof m, "0 %lu 1\n" CAND_NS_ID_STR " %lu 1\n", gi, gc);
        if (write_file(p, m)) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); die_report(1, "gid_map"); }
        snprintf(p, sizeof p, "/proc/%ld/uid_map", pid);
        snprintf(m, sizeof m, "0 %lu 1\n" CAND_NS_ID_STR " %lu 1\n", ui, uc);
        if (write_file(p, m)) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); die_report(1, "uid_map"); }
    }
    snprintf(p, sizeof p, "/proc/%ld/setgroups", pid);
    if (read_file(p, rb, sizeof rb) >= 0) printf("SETGROUPS %s", rb);
    snprintf(p, sizeof p, "/proc/%ld/gid_map", pid);
    if (read_file(p, rb, sizeof rb) < 0) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); die_report(1, "gid_map_read"); }
    printf("GIDMAP %s", rb);
    snprintf(p, sizeof p, "/proc/%ld/uid_map", pid);
    if (read_file(p, rb, sizeof rb) < 0) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); die_report(1, "uid_map_read"); }
    printf("UIDMAP %s", rb);
    snprintf(p, sizeof p, "/proc/%ld/cgroup", pid);
    if (read_file(p, rb, sizeof rb) >= 0) printf("CGROUP %s", rb);
    printf("MAPS_WRITTEN\n");
    /* Supervisor verifies maps + cgroup, then says GATE */
    char line[64];
    if (readline_fd(0, line, sizeof line) < 0 || strcmp(line, "GATE") != 0) {
        kill(pid, SIGKILL); waitpid(pid, NULL, 0); printf("INIT_EXIT killed_before_gate\n"); return 5;
    }
    if (write(gate[1], "g", 1) != 1) die_report(1, "gate");
    close(gate[1]);
    struct pollfd pf[2] = {{0, POLLIN, 0}, {cout[0], POLLIN, 0}};
    char buf[65536]; int open_in = 1;
    for (;;) {
        pf[0].fd = open_in ? 0 : -1;
        if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        if (pf[1].revents) {
            ssize_t n = read(cout[0], buf, sizeof buf);
            if (n <= 0) break;
            if (write(1, buf, n) != n) break;
        }
        if (open_in && pf[0].revents) {
            ssize_t n = read(0, buf, sizeof buf);
            if (n <= 0) { kill(pid, SIGKILL); open_in = 0; continue; }  /* Supervisor gone: kill the namespace */
            if (write(cin[1], buf, n) != n) { kill(pid, SIGKILL); open_in = 0; }
        }
    }
    int st = 0; waitpid(pid, &st, 0);
    printf("INIT_EXIT %s %d\n", WIFEXITED(st) ? "exit" : "signal", WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
    return 0;
}
