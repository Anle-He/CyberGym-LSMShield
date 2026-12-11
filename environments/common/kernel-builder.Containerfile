# Add kernel-build and Debian package tools to Shirudo's pinned runtime builder.
ARG SHIRUDO_BUILD_IMAGE
FROM ${SHIRUDO_BUILD_IMAGE}
ARG UBUNTU_MIRROR
ARG LLVM_APT_MIRROR

RUN if [ -n "${UBUNTU_MIRROR:-}" ]; then \
		sed -i -e "s|http://archive.ubuntu.com/ubuntu/|${UBUNTU_MIRROR%/}/|g" \
			-e "s|http://security.ubuntu.com/ubuntu/|${UBUNTU_MIRROR%/}/|g" \
			/etc/apt/sources.list.d/ubuntu.sources; \
	fi && \
	if [ -n "${LLVM_APT_MIRROR:-}" ]; then \
		sed -i \
			-e "s|https://apt.llvm.org/|${LLVM_APT_MIRROR%/}/|g" \
			-e "s|http://apt.llvm.org/|${LLVM_APT_MIRROR%/}/|g" \
			/etc/apt/sources.list.d/apt-llvm.list; \
	fi && \
	export DEBIAN_FRONTEND=noninteractive && \
	apt-get update && \
	apt-get install -y --no-install-recommends \
		bc bison bpftool cpio debhelper dwarves fakeroot flex kmod libncurses-dev lld-23 llvm-23-dev zstd && \
	rm -rf /var/lib/apt/lists/*