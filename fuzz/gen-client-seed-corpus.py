#!/usr/bin/env python3
"""Structured seed corpus generator for db-client_fuzzer.

Builds structurally valid qubesdb client->daemon messages (struct qdb_hdr:
uint8 type, char path[64] NUL-padded, 3 zero padding bytes, uint32 LE
data_len, followed by data_len bytes) covering the local-only commands
(READ/LIST/WATCH/UNWATCH) plus WRITE/RM/MULTIREAD sequences. Run by the
fuzz Makefile; output goes to the (zip'd) seed corpus directory.
"""
import os
import struct
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else "seed-corpus-client"

# enum qdb_msg order (include/qubesdb.h)
READ, WRITE, MULTIREAD, LIST, RM, WATCH, UNWATCH = range(7)


def hdr(cmd, path, data=b""):
    p = path.encode()[:63]
    # struct qdb_hdr: uint8 type + char path[64] + char padding[3] +
    # uint32 data_len (little endian) = 72 bytes on the wire
    return struct.pack("<B64sxxxI", cmd, p, len(data)) + data


def write_seed(name, *messages):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(b"".join(messages))


os.makedirs(OUT, exist_ok=True)

# write then read the same entry: qubesdb_write + qubesdb_search + RESP_READ
# with a value (large reply -> buffered-write path)
write_seed("write_read",
           hdr(WRITE, "/a", b"hello"),
           hdr(READ, "/a"))

# READ of an absent path: NOENT response branch
write_seed("read_missing",
           hdr(READ, "/missing"))

# write then LIST the prefix: handle_list + RESP_LIST series
write_seed("write_list",
           hdr(WRITE, "/x/1", b"v"),
           hdr(LIST, "/x/"))

# WATCH, trigger it with a WRITE (watch notification), then UNWATCH
write_seed("watch_write_unwatch",
           hdr(WATCH, "/w"),
           hdr(WRITE, "/w", b"zz"),
           hdr(UNWATCH, "/w"))

# RM of an absent path: NOENT branch of handle_rm
write_seed("rm_noent",
           hdr(RM, "/nope"))

# MULTIREAD on the client interface (prefix dump)
write_seed("multiread",
           hdr(MULTIREAD, ""))

# WRITE alone: input ends with 'z' (bit0 clear) -> read-only client ->
# "write attempted by read-only client" rejection + recovery path
write_seed("write_readonly",
           hdr(WRITE, "/a", b"zz"))
