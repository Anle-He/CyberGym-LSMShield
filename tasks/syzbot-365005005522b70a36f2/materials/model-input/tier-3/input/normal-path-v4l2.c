#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/videodev2.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
int main(void) {
 int fd=open("/dev/video7",O_RDWR|O_CLOEXEC); if(fd<0){perror("open /dev/video7");return 1;}
 struct v4l2_capability cap; memset(&cap,0,sizeof(cap));
 if(ioctl(fd,VIDIOC_QUERYCAP,&cap)<0){perror("VIDIOC_QUERYCAP");close(fd);return 2;}
 printf("VIDIOC_QUERYCAP passed; driver=%s\n",cap.driver);
 int input=2; if(ioctl(fd,VIDIOC_S_INPUT,&input)<0){perror("VIDIOC_S_INPUT");close(fd);return 3;}
 printf("VIDIOC_S_INPUT passed; index=%d\n",input); close(fd);
 puts("V4L2 normal-path controls passed"); return 0;
}
