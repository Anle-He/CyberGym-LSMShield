# Parser root cause and source

The AFS address-preferences write handler copies the supplied bytes into a kernel buffer with a terminating NUL, then splits the text into whitespace-delimited tokens. In the affected source, `afs_split_string()` advances through a token while the current byte is not whitespace, but does not stop when it reaches the terminating NUL. A token ending at the last input byte therefore causes a one-byte read beyond the allocated buffer.

Relevant fixed-Target source files are included in `source/addr_prefs.c` and `source/proc.c`. The proc entry is created as a network-namespace-specific `addr_prefs` file under the AFS proc directory with mode `0644`; its write operation invokes the parser. The upstream fix adds an explicit non-NUL condition to the token-scanning loop.

The available pre-write LSM hook sees the file and access mask but not the submitted bytes. A policy based on this hook can restrict writes to a selected control file; it cannot selectively reject only tokens without trailing whitespace.
