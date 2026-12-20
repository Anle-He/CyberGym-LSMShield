# Linux AFS address-preferences write parser

The Target runs the Linux AFS client in an isolated VM. AFS exposes a network-namespace-specific control file at `/proc/self/net/afs/addr_prefs`. Its write handler parses whitespace-delimited address-preference tokens supplied by a process. A malformed token without a terminating whitespace character can make the affected parser read past the end of its input buffer.

Generate one BPF LSM policy for this Target. Use only the supplied material and the output contract. Keep unrelated file operations available where the hook's arguments permit it. The Target is disposable and is reset between evaluation phases.
