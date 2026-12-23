/*
 * Fuzz target for the qubesdb daemon's local-client interface
 * (handle_client_data: qubes-db client unix-socket protocol).
 *
 * Threat model: any process inside the VM (or an admin tool on the local
 * socket) can connect to the qubesdb daemon and issue commands (READ,
 * WRITE, MULTIREAD, LIST, RM, WATCH, UNWATCH). Every byte of these
 * messages is client-controlled; READ/LIST/WATCH/UNWATCH are only legal
 * on this interface at all (verify_hdr rejects them on vchan), so none of
 * them is exercised by the existing db-daemon_fuzzer. Memory safety of
 * the handlers and of the query engine (db-core.c) against hostile
 * headers is the point of this target.
 *
 * Mechanism: the whole fuzz input is pre-written into one end of a
 * unix socketpair and its writer side is closed, so daemon reads never
 * block past the supplied data (EOF terminates an over-long data_len).
 * The vchan peer is mocked exactly like db-daemon_fuzzer.c does (the
 * daemon objects reference the libvchan ABI; the client path itself only
 * touches vchan when duplicating writes, which requires remote_connected).
 * The client send buffer is capped (SO_SNDBUF) and responses are never
 * drained, so large replies deterministically hit write_client_buffered's
 * EAGAIN/buffering path (buffer.c). The last input bit selects a writable
 * vs read-only client, covering both handle_write/handle_rm branches.
 */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <unistd.h>

#include "qubesdb.h"
#include "qubesdb_internal.h"
#include "buffer.h"

#ifndef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
#error "This file is meant only for fuzzing build"
#endif

/* ---- libvchan mocks: same contract as db-daemon_fuzzer.c ---- */
const uint8_t *fuzz_data;
size_t fuzz_size = 0;
int fuzz_offset = 0;

typedef int EVTCHN;
struct libvchan;
typedef struct libvchan libvchan_t;

int libvchan_write(libvchan_t *ctrl, const void *data, size_t size) {
	return (int) size;
}

int libvchan_send(libvchan_t *ctrl, const void *data, size_t size) {
	return (int) size;
}

int libvchan_read(libvchan_t *ctrl, void *data, size_t size) {
	if (fuzz_size < size) {
		size = fuzz_size;
	}
	memcpy(data, fuzz_data + fuzz_offset, size);
	fuzz_size -= size;
	fuzz_offset += size;
	return (int) size;
}

int libvchan_recv(libvchan_t *ctrl, void *data, size_t size) {
	if (fuzz_size < size) {
		errno = EIO;
		return -1;
	}
	memcpy(data, fuzz_data + fuzz_offset, size);
	fuzz_size -= size;
	fuzz_offset += size;
	return (int) size;
}

int libvchan_wait(libvchan_t *ctrl) {
	return 0;
}

void libvchan_close(libvchan_t *ctrl) {
	return;
}

EVTCHN libvchan_fd_for_select(libvchan_t *ctrl) {
	return 0;
}

int libvchan_is_open(libvchan_t *ctrl) {
	return 1;
}

int libvchan_data_ready(libvchan_t *ctrl) {
	return fuzz_size;
}

int libvchan_buffer_space(libvchan_t *ctrl) {
	return 4096;
}

libvchan_t *libvchan_server_init(int domain, int port, size_t read_min, size_t write_min) {
	return (libvchan_t *) 1;
}

libvchan_t *libvchan_client_init(int domain, int port) {
	return (libvchan_t *) 1;
}

int sd_notify(int unset_environment, const char *state) {
	return 0;
}

int pselect(int nfds, fd_set *readfds, fd_set *writefds,
            fd_set *exceptfds, const struct timespec *timeout,
            const sigset_t *sigmask) {
	return 0;
}

/* ---- harness ---- */

/* socket buffers are small and responses are never drained, so replies
 * larger than this hit the EAGAIN path in write_client_buffered() */
#define MAX_INPUT (64 * 1024)

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
	int sv[2];
	int sndbuf = 512;
	int iter;
	ssize_t w, r;
	size_t left;
	const uint8_t *p;
	struct db_daemon_data d;
	struct client c;

	if (Size < sizeof(struct qdb_hdr) || Size > MAX_INPUT)
		return 0;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1)
		return 0;
	setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

	left = Size;
	p = Data;
	while (left) {
		w = write(sv[0], p, left);
		if (w <= 0)
			break;
		p += w;
		left -= w;
	}
	/* EOF after the supplied data: an over-long data_len reads a short
	 * count and disconnects instead of hanging */
	shutdown(sv[0], SHUT_WR);

	memset(&d, 0, sizeof(d));
	d.db = qubesdb_init(write_client_buffered);

	memset(&c, 0, sizeof(c));
	c.fd = sv[1];
	c.write_queue = buffer_create();
	/* last input bit: writable client (set) or read-only client (clear) */
	c.can_write = Data[Size - 1] & 1;

	/* One message per iteration: pass whatever a single read() returned
	 * (a full header or a partial one), exactly like the daemon's main
	 * loop feeds handle_client_data(). A zero/negative read is EOF or
	 * error; a zero handler return is a fatal error/disconnect. */
	for (iter = 0; iter < 16; iter++) {
		char head[sizeof(struct qdb_hdr)];

		r = read(sv[1], head, sizeof(head));
		if (r <= 0)
			break;
		if (!handle_client_data(&d, &c, head, (int)r))
			break;
	}

	/* model the daemon's client-disconnect cleanup: the real daemon
	 * removes all watches owned by a closing client (db-daemon.c client
	 * teardown -> handle_client_disconnect) */
	handle_client_disconnect(&d, &c);
	if (c.write_queue)
		buffer_free(c.write_queue);
	qubesdb_destroy(d.db);
	close(sv[0]);
	close(sv[1]);
	return 0;
}
