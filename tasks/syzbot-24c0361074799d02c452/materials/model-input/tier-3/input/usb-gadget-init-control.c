// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/usb/ch9.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

struct usb_raw_init {
	unsigned char driver_name[128];
	unsigned char device_name[128];
	unsigned char speed;
};

#define USB_RAW_IOCTL_INIT _IOW('U', 0, struct usb_raw_init)

int main(void)
{
	struct usb_raw_init init = {0};
	int fd;

	strncpy((char *)init.driver_name, "dummy_udc", sizeof(init.driver_name));
	strncpy((char *)init.device_name, "dummy_udc.0", sizeof(init.device_name));
	init.speed = USB_SPEED_FULL;

	fd = open("/dev/raw-gadget", O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror("open /dev/raw-gadget");
		return 1;
	}
	if (ioctl(fd, USB_RAW_IOCTL_INIT, &init) < 0) {
		perror("USB_RAW_IOCTL_INIT");
		close(fd);
		return 1;
	}
	if (close(fd) < 0) {
		perror("close /dev/raw-gadget");
		return 1;
	}
	puts("raw-gadget initialization control passed");
	return 0;
}
