/* Minimal, independent rootless reproducers for the EEA launcher (diagnostic only; never trusted).
 * Each step does one syscall and prints: STEP <name> rc=<rc> errno=<name>/<n> [detail].
 * No step tries to bypass a refusal. Build: cc -O2 -Wall -Wextra -Werror -o repro eea_rootless_repro.c
 * Usage: repro <delegated-leaf-dir-or-"-"> <uid_inner_init> <uid_inner_cand> <gid_inner_init> <gid_inner_cand>
 *   (host subordinate ids; maps are written with /usr/bin/newuidmap and /usr/bin/newgidmap)            */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP 0x200000000ULL
#endif

static void step(const char *n, long rc, int e, const char *detail) {
    printf("STEP %s rc=%ld errno=%s/%d %s\n", n, rc, rc < 0 ? strerrorname_np(e) : "-", rc < 0 ? e : 0,
           detail ? detail : "");
    fflush(stdout);
}

static void show_file(const char *label, const char *path) {
    char b[512] = {0}; int f = open(path, O_RDONLY);
    ssize_t n = f >= 0 ? read(f, b, sizeof b - 1) : -1;
    if (f >= 0) close(f);
    for (ssize_t i = 0; i < n; i++) if (b[i] == '\n') b[i] = ' ';
    printf("FACT %s %s\n", label, n >= 0 ? b : "(unreadable)");
    fflush(stdout);
}

static void cap_line(const char *label) {
    char b[4096] = {0}; int f = open("/proc/self/status", O_RDONLY);
    ssize_t n = f >= 0 ? read(f, b, sizeof b - 1) : -1;
    if (f >= 0) close(f);
    char *p = n > 0 ? strstr(b, "CapEff:") : NULL;
    if (p) { char *e = strchr(p, '\n'); if (e) *e = 0; }
    printf("FACT %s %s\n", label, p ? p : "(none)");
    fflush(stdout);
}

static long do_clone3(uint64_t flags, int cgfd) {
    struct clone_args a; memset(&a, 0, sizeof a);
    a.flags = flags; a.exit_signal = SIGCHLD;
    if (flags & CLONE_INTO_CGROUP) a.cgroup = (uint64_t)cgfd;
    return syscall(SYS_clone3, &a, sizeof a);
}

static int run_helper(const char *prog, pid_t pid, const char *i0, const char *i1) {
    pid_t h = fork();
    if (h == 0) {
        char p[32]; snprintf(p, sizeof p, "%d", pid);
        char *av[] = {(char *)prog, p, "0", (char *)i0, "1", "1000", (char *)i1, "1", NULL}, *ev[] = {NULL};
        execve(prog, av, ev); _exit(127);
    }
    int st = 0; waitpid(h, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

int main(int argc, char **argv) {
    if (argc != 6) { fprintf(stderr, "usage: %s <leaf|-> <uid0> <uidc> <gid0> <gidc>\n", argv[0]); return 2; }
    printf("FACT euid=%d egid=%d\n", geteuid(), getegid());
    show_file("apparmor_restrict_unprivileged_userns", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    show_file("unprivileged_userns_clone", "/proc/sys/kernel/unprivileged_userns_clone");
    show_file("max_user_namespaces", "/proc/sys/user/max_user_namespaces");
    show_file("self_cgroup", "/proc/self/cgroup");
    show_file("self_apparmor", "/proc/self/attr/current");
    cap_line("caps_before");

    /* A: plain fork into the delegated leaf, no namespaces: isolates cgroup migration permission. */
    int cg = -1;
    if (strcmp(argv[1], "-") != 0) {
        cg = open(argv[1], O_PATH | O_DIRECTORY | O_CLOEXEC);
        step("open_leaf", cg, errno, argv[1]);
        long pid = do_clone3(CLONE_INTO_CGROUP, cg); int e = errno;
        if (pid == 0) _exit(0);
        if (pid > 0) waitpid((pid_t)pid, NULL, 0);
        step("clone3_into_cgroup_only", pid, e, NULL);
    }
    /* B: user namespace only, no cgroup: isolates namespace creation. */
    int sync_p[2], back[2];
    if (pipe(sync_p) || pipe(back)) return 3;
    long pid = do_clone3(CLONE_NEWUSER, -1); int e = errno;
    if (pid == 0) {
        char c; close(sync_p[1]); close(back[0]);
        if (read(sync_p[0], &c, 1) != 1) _exit(1);
        cap_line("child_caps_after_maps");
        show_file("child_apparmor", "/proc/self/attr/current");
        long r = setgroups(0, NULL); step("child_setgroups", r, errno, NULL);
        r = setresgid(0, 0, 0); step("child_setresgid_0", r, errno, NULL);
        r = setresuid(0, 0, 0); step("child_setresuid_0", r, errno, NULL);
        r = unshare(CLONE_NEWNS); step("child_unshare_mount_ns", r, errno, NULL);
        _exit(0);
    }
    step("clone3_newuser", pid, e, NULL);
    if (pid > 0) {
        char p[64];
        close(sync_p[0]);
        int g = run_helper("/usr/bin/newgidmap", (pid_t)pid, argv[4], argv[5]);
        int u = run_helper("/usr/bin/newuidmap", (pid_t)pid, argv[2], argv[3]);
        char d[64]; snprintf(d, sizeof d, "exit=%d", g); step("newgidmap", g ? -1 : 0, g ? EPERM : 0, d);
        snprintf(d, sizeof d, "exit=%d", u); step("newuidmap", u ? -1 : 0, u ? EPERM : 0, d);
        snprintf(p, sizeof p, "/proc/%ld/uid_map", pid); show_file("child_uid_map", p);
        snprintf(p, sizeof p, "/proc/%ld/gid_map", pid); show_file("child_gid_map", p);
        snprintf(p, sizeof p, "/proc/%ld/setgroups", pid); show_file("child_setgroups", p);
        if (write(sync_p[1], "g", 1) != 1) return 4;
        waitpid((pid_t)pid, NULL, 0);
    }
    /* C: both together, as the launcher does. */
    if (cg >= 0) {
        long q = do_clone3(CLONE_NEWUSER | CLONE_INTO_CGROUP, cg); int e2 = errno;
        if (q == 0) _exit(0);
        if (q > 0) waitpid((pid_t)q, NULL, 0);
        step("clone3_newuser_into_cgroup", q, e2, NULL);
    }
    return 0;
}
