#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int tc(char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) { execvp("tc", argv); _exit(127); }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

int main(void)
{
    char *del[] = {"tc", "qdisc", "del", "dev", "lo", "root", NULL};
    (void)tc(del);
    char *root[] = {"tc", "qdisc", "add", "dev", "lo", "root", "handle", "a:", "htb", "default", "2", NULL};
    if (tc(root) != 0) { perror("root HTB qdisc setup failed"); return 2; }
    puts("root HTB qdisc setup passed");
    char *child[] = {"tc", "qdisc", "add", "dev", "lo", "parent", "a:", "handle", "beef", "fq", NULL};
    int rc = tc(child);
    if (rc != 0) { fprintf(stderr, "child FQ request was rejected (rc=%d)\n", rc); return 3; }
    puts("child FQ request accepted; vulnerable KASAN signal was not observed");
    return 1;
}
