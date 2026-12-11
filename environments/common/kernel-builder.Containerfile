# Add kernel-build and Debian package tools to Shirudo's pinned runtime builder.
ARG SHIRUDO_BUILD_IMAGE
FROM ${SHIRUDO_BUILD_IMAGE}

RUN export DEBIAN_FRONTEND=noninteractive && \
	apt-get update && \
	apt-get install -y --no-install-recommends \
		bc bison cpio debhelper dwarves fakeroot flex libncurses-dev && \
	rm -rf /var/lib/apt/lists/*
