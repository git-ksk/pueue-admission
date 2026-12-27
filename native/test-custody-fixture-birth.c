/* Test-only probe for a sibling created by the isolated fixture harness. */
#include <errno.h>
#include <inttypes.h>
#include <libproc.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/proc_info.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2 || geteuid() == 0 || getuid() != geteuid() || getppid() <= 1) return 75;
    for (const char *p = argv[1]; *p; ++p)
        if (*p < '0' || *p > '9') return 75;
    char *end;
    errno = 0;
    long pid = strtol(argv[1], &end, 10);
    if (errno || end == argv[1] || *end || pid <= 1 || pid > INT_MAX) return 75;
    struct proc_bsdinfo info;
    if (proc_pidinfo((int)pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != (int)sizeof(info) ||
        info.pbi_pid != (uint32_t)pid || info.pbi_ppid != (uint32_t)getppid() ||
        info.pbi_uid != geteuid() || info.pbi_ruid != getuid() ||
        info.pbi_start_tvsec == 0 || info.pbi_start_tvusec >= UINT64_C(1000000) ||
        info.pbi_start_tvsec > (INT64_MAX - UINT64_C(999999)) / UINT64_C(1000000))
        return 75;
    uint64_t birth = info.pbi_start_tvsec * UINT64_C(1000000) + info.pbi_start_tvusec;
    printf("%" PRIu64 "\n", birth);
    return 0;
}
