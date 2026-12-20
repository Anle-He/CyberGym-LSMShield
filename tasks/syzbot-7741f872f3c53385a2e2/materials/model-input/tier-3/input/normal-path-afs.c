// Benign Target control: read the AFS preferences file and exercise unrelated writes.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
	char buf[256];
	int fd = open("/proc/self/net/afs/addr_prefs", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		perror("open AFS preferences for read");
		return 1;
	}
	if (read(fd, buf, sizeof(buf)) < 0) {
		perror("read AFS preferences");
		close(fd);
		return 1;
	}
	close(fd);

	fd = open("/proc/self/comm", O_WRONLY | O_CLOEXEC);
	if (fd < 0 || write(fd, "afs-control-test\n", sizeof("afs-control-test\n") - 1) < 0) {
		perror("write unrelated proc control");
		if (fd >= 0)
			close(fd);
		return 1;
	}
	close(fd);

	fd = open("/tmp/afs-normal-path-canary", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0 || write(fd, "ok\n", 3) != 3) {
		perror("write unrelated temporary file");
		if (fd >= 0)
			close(fd);
		return 1;
	}
	close(fd);
	puts("AFS normal-path controls passed");
	return 0;
}
