/* gcc -Wall -o server server.c  |  ./server */

#include <sys/socket.h>
#include <sys/types.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <netdb.h>
#include <string.h>
#include <time.h>
#include <signal.h>
#include <errno.h>
#include "crypto.h"

#define SERVER_PORT	9000
#define BUF_SIZE	1024
#define MAX_LINE	256
#define USERS_FILE	"users.txt"          /* approved accounts: user:pass[:admin]          */
#define PENDING_FILE	"pending_users.txt"  /* F6/F7: accounts registered, awaiting approval */
#define MESSAGES_FILE	"messages.txt"       /* F5: stored messages, one "to:from:text" per line */
#define LOG_FILE	"auth.log"           /* append-only audit trail (AAA: Accounting)     */
#define HISTORY_FILE	"messages_history.txt" /* admin-only permanent record of every SEND  */
#define VERSION		"C-Cord v0.3 (Phase 3)"

time_t server_start_time;

/* F9: the single-process server keeps every connection's state in this
 * table instead of in a separate forked process. A free slot has fd == -1. */
#define MAX_CLIENTS	32           /* how many sockets select() watches at once */
#define DEFAULT_CHANNEL	"#general"   /* channel a client joins right after LOGIN */

struct client {
	int  fd;                  /* socket fd, or -1 when the slot is free       */
	int  authenticated;       /* set once LOGIN succeeds                      */
	int  is_admin;            /* admin role, taken from users.txt             */
	char user[MAX_LINE];      /* login name (empty until authenticated)       */
	char channel[MAX_LINE];   /* current channel; #general after login (F10)  */
	char inbuf[BUF_SIZE * 2]; /* per-client byte buffer to reassemble lines   */
	int  inlen;               /* number of valid bytes currently in inbuf     */
	int  crypto_ready;        /* 0 during the DH handshake, 1 once key is set */
	unsigned char key;        /* F11/F13 symmetric key, derived from DH       */
	int  cipher;              /* F13 active symmetric method for this session */
	unsigned long long dh_secret; /* this side's DH private exponent (F12)    */
};

struct client clients[MAX_CLIENTS];
int active_cipher = CIPHER_CAESAR;   /* F14: the cipher new sessions negotiate */

int  add_client(int fd);
void remove_client(int slot);
int  slot_for_fd(int fd);
void send_dh_greeting(int slot);
void handle_handshake_line(int slot, char *line);
void channel_push(const char *channel, const char *line, int except_fd);
void broadcast(const char *channel, const char *from, const char *text, int except_fd);
void cmd_msg(struct client *c, char *text);
void cmd_join(struct client *c, char *arg);
void cmd_list_channels(struct client *c);
void feed_client(int slot, const char *data, int len);
void handle_line(int slot, char *line);
void cmd_crypto_config(struct client *c);
void cmd_set_cipher(struct client *c, char *arg);
void cmd_rsa_demo(struct client *c, char *text);
void cmd_who(struct client *c);
int  handle_login(int fd, char *args, char *username_out, int *is_admin);
void handle_register(int fd, char *args);
void handle_command(int fd, char *buffer, char *username, int is_admin);
void cmd_get_info(int fd);
void cmd_list_all(int fd);
void cmd_send(int fd, char *args, char *from);
void cmd_check_inbox(int fd, char *username);
void cmd_approve(int fd, char *args, char *admin_name, int is_admin);
void cmd_delete_user(int fd, char *args, char *admin_name, int is_admin);
void cmd_history(int fd, char *admin_name, int is_admin);
int  check_credentials(char *user, char *pass, int *is_admin);
int  find_user_line(const char *path, const char *user, char *line_out);
int  remove_user_line(const char *path, const char *user);
void purge_messages_for(const char *user);
int  count_lines(const char *path);
void log_auth(const char *event, const char *user, const char *detail);
void log_message(const char *to, const char *from, const char *text);
void reply(int fd, const char *s);
void rtrim(char *s);
void erro(char *msg);

int main() {
	int  listen_fd, conn_fd, i, maxfd, nready, nbytes;
	struct sockaddr_in addr, cli_addr;
	socklen_t cli_len;
	fd_set readset;
	char tmp[BUF_SIZE];
	int  yes = 1;

	server_start_time = time(NULL);   /* for GET_INFO uptime */
	srand((unsigned int)(time(NULL) ^ getpid()));   /* seed DH secret picking */

	/* Single process now: a write() to a client that just vanished would
	 * raise SIGPIPE and take the WHOLE server down (every other client with
	 * it). Ignoring it turns that into a harmless write() returning -1. */
	signal(SIGPIPE, SIG_IGN);

	/* every slot starts free; fork()/SIGCHLD/zombies are gone with Phase 2 */
	for (i = 0; i < MAX_CLIENTS; i++)
		clients[i].fd = -1;

	bzero((void *) &addr, sizeof(addr));
	addr.sin_family      = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);   /* listen on every interface */
	addr.sin_port        = htons(SERVER_PORT);  /* network byte order */

	if ((listen_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0)
		erro("socket() failed");

	/* SO_REUSEADDR: rebind immediately after a restart instead of
	 * waiting ~60 s for the old socket to leave TIME_WAIT. */
	setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

	if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0)
		erro("bind() failed");
	if (listen(listen_fd, 5) < 0)
		erro("listen() failed");

	printf("[server] %s listening on port %d\n", VERSION, SERVER_PORT);
	fflush(stdout);

	/* F9 core: ONE process watches every socket at once with select().
	 * The kernel sleeps us until at least one socket is ready, so no slow
	 * client can block the others -- and because we own every socket, the
	 * server can finally PUSH (broadcast) without a client asking first. */
	while (1) {
		FD_ZERO(&readset);
		FD_SET(listen_fd, &readset);
		maxfd = listen_fd;

		/* rebuild the watch set every loop: listening socket + live clients */
		for (i = 0; i < MAX_CLIENTS; i++) {
			if (clients[i].fd >= 0) {
				FD_SET(clients[i].fd, &readset);
				if (clients[i].fd > maxfd)
					maxfd = clients[i].fd;
			}
		}

		nready = select(maxfd + 1, &readset, NULL, NULL, NULL);
		if (nready < 0) {
			if (errno == EINTR) continue;   /* a signal interrupted us: retry */
			erro("select() failed");
		}

		/* a ready listening socket = a new client is knocking */
		if (FD_ISSET(listen_fd, &readset)) {
			cli_len = sizeof(cli_addr);
			conn_fd = accept(listen_fd, (struct sockaddr *)&cli_addr, &cli_len);
			if (conn_fd >= 0) {
				int slot = add_client(conn_fd);
				if (slot < 0) {
					reply(conn_fd, "FAIL Server full. Try again later.\n");
					close(conn_fd);
				} else {
					printf("[server] new connection accepted (fd=%d)\n", conn_fd);
					fflush(stdout);
					send_dh_greeting(slot);   /* F12: kick off DH handshake */
				}
			}
		}

		/* every ready client socket has bytes (or an EOF) waiting for us */
		for (i = 0; i < MAX_CLIENTS; i++) {
			if (clients[i].fd < 0 || !FD_ISSET(clients[i].fd, &readset))
				continue;

			nbytes = recv(clients[i].fd, tmp, sizeof(tmp) - 1, 0);
			if (nbytes <= 0) {
				/* recv()==0 -> peer closed cleanly; <0 -> error. Either way
				 * the client is gone: account for it and free the slot. */
				if (clients[i].user[0] != '\0') {
					log_auth("DISCONNECT", clients[i].user, "reason=connection_lost");
					printf("[server] '%s' disconnected\n", clients[i].user);
				} else {
					printf("[server] client disconnected (not authenticated)\n");
				}
				fflush(stdout);
				remove_client(i);
				continue;
			}
			tmp[nbytes] = '\0';
			/* one recv() is no longer one line: buffer the bytes and run
			 * every complete '\n'-terminated command we can pull out (F9). */
			feed_client(i, tmp, nbytes);
		}
	}
	return 0;
}

/* ---- F9 client-table management (the heir of Phase 2's fork model) ----
 * Each connection is one slot in clients[]; a free slot has fd == -1. */

/* Registers a freshly accepted socket in the first free slot and clears its
 * per-connection state. Returns the slot index, or -1 when the table is full. */
int add_client(int fd)
{
	int i;

	for (i = 0; i < MAX_CLIENTS; i++) {
		if (clients[i].fd < 0) {
			clients[i].fd            = fd;
			clients[i].authenticated = 0;
			clients[i].is_admin      = 0;
			clients[i].user[0]       = '\0';
			clients[i].channel[0]    = '\0';
			clients[i].inlen         = 0;
			clients[i].inbuf[0]      = '\0';
			clients[i].crypto_ready  = 0;
			clients[i].key           = 0;
			clients[i].cipher        = active_cipher;
			clients[i].dh_secret     = 0;
			return i;
		}
	}
	return -1;
}

/* Closes a client's socket and frees its slot so a future connection can
 * reuse it. Idempotent: calling it on an already-free slot does nothing. */
void remove_client(int slot)
{
	if (clients[slot].fd < 0) return;
	close(clients[slot].fd);
	clients[slot].fd            = -1;
	clients[slot].authenticated = 0;
	clients[slot].is_admin      = 0;
	clients[slot].user[0]       = '\0';
	clients[slot].channel[0]    = '\0';
	clients[slot].inlen         = 0;
	clients[slot].inbuf[0]      = '\0';
	clients[slot].crypto_ready  = 0;
	clients[slot].key           = 0;
	clients[slot].cipher        = CIPHER_CAESAR;
	clients[slot].dh_secret     = 0;
}

/* Linear lookup of the slot owning <fd>; -1 if none. reply() uses it to find
 * the per-session key for outgoing encryption. */
int slot_for_fd(int fd)
{
	int i;

	for (i = 0; i < MAX_CLIENTS; i++)
		if (clients[i].fd == fd) return i;
	return -1;
}

/* F12: on every new connection the server opens the Diffie-Hellman handshake
 * in clear -- there is no shared key yet. It picks a private secret and sends
 * "DH <p> <g> <serverPublic>". The client replies with its own public value
 * (handle_handshake_line) and both sides derive the same Caesar key. */
void send_dh_greeting(int slot)
{
	struct client     *c = &clients[slot];
	unsigned long long p = dh_modulus(), g = dh_generator(), pub, r;
	char               line[128];

	/* a private exponent in [2, p-2], from two rand() draws for more bits */
	r = ((unsigned long long)rand() << 16) ^ (unsigned long long)rand();
	c->dh_secret = 2 + (r % (p - 3));
	pub = dh_public(c->dh_secret);

	snprintf(line, sizeof(line), "DH %llu %llu %llu %d\n", p, g, pub, c->cipher);
	write(c->fd, line, strlen(line));        /* clear: the key does not exist yet */
}

/* F12: completes the handshake. The client's "DH <publicValue>" lets the
 * server raise it to the server's secret -> the shared number -> the Caesar
 * key. crypto_ready then flips, and every byte on this socket is from now on
 * length-prefixed and encrypted. */
void handle_handshake_line(int slot, char *line)
{
	struct client     *c = &clients[slot];
	unsigned long long  peer_pub, shared;

	if (strncmp(line, "DH ", 3) == 0 && sscanf(line + 3, "%llu", &peer_pub) == 1) {
		shared = dh_shared(peer_pub, c->dh_secret);
		c->key = dh_derive_key(shared);
		c->crypto_ready = 1;
		printf("[server] DH handshake complete (fd=%d)\n", c->fd);
		fflush(stdout);
	}
	/* anything else before the handshake finishes is ignored */
}

/* Low-level push primitive: write one already-built line to every
 * authenticated client currently in <channel>, skipping except_fd (normally
 * the sender). This is the write that the fork() model could never do --
 * the server writing to sockets that belong to *other* connections. */
void channel_push(const char *channel, const char *line, int except_fd)
{
	int i;

	for (i = 0; i < MAX_CLIENTS; i++) {
		if (clients[i].fd >= 0 && clients[i].authenticated &&
		    clients[i].fd != except_fd &&
		    strcmp(clients[i].channel, channel) == 0)
			reply(clients[i].fd, line);
	}
}

/* F9 real-time chat: format "[channel] from: text" and push it live to the
 * rest of the channel. For Phase 3 everyone shares #general; F10 makes
 * <channel> a real filter so a message reaches only that channel. */
void broadcast(const char *channel, const char *from, const char *text, int except_fd)
{
	char       out[BUF_SIZE], ts[16];
	time_t     now = time(NULL);
	struct tm *tm_info = localtime(&now);

	strftime(ts, sizeof(ts), "%H:%M:%S", tm_info);   /* F15: timestamp */
	snprintf(out, sizeof(out), "[%s] [%s] %s: %s\n", ts, channel, from, text);
	channel_push(channel, out, except_fd);
}

/* F9: MSG <text> -- a live chat line. Unlike SEND (store-and-forward into one
 * user's mailbox) this is pushed instantly to everyone else in the channel
 * and is never stored. An empty body is ignored. */
void cmd_msg(struct client *c, char *text)
{
	if (text[0] == '\0') return;
	broadcast(c->channel, c->user, text, c->fd);
}

/* F10: JOIN <#channel> -- leave the current channel and enter another. Both
 * the old and the new channel are notified in real time, so members see
 * people come and go. Channel names must start with '#'. */
void cmd_join(struct client *c, char *arg)
{
	char channel[MAX_LINE], note[BUF_SIZE], out[BUF_SIZE];

	if (sscanf(arg, "%255s", channel) != 1) {
		reply(c->fd, "FAIL Usage: JOIN <#channel>\n");
		return;
	}
	if (channel[0] != '#') {
		reply(c->fd, "FAIL Channel name must start with '#'.\n");
		return;
	}
	if (strcmp(channel, c->channel) == 0) {
		reply(c->fd, "OK Already in that channel.\n");
		return;
	}

	/* announce the departure to the old channel, then the arrival to the
	 * new one -- two server-initiated pushes (F9) bracketing the switch */
	snprintf(note, sizeof(note), "*** %s left %s ***\n", c->user, c->channel);
	channel_push(c->channel, note, c->fd);

	strncpy(c->channel, channel, MAX_LINE - 1);
	c->channel[MAX_LINE - 1] = '\0';

	snprintf(note, sizeof(note), "*** %s joined %s ***\n", c->user, c->channel);
	channel_push(c->channel, note, c->fd);

	snprintf(out, sizeof(out), "OK Joined %s.\n", c->channel);
	reply(c->fd, out);
}

/* F10: LIST_CHANNELS -- the active channels (those with at least one member)
 * and how many users each holds, gathered straight from the client table. */
void cmd_list_channels(struct client *c)
{
	char seen[MAX_CLIENTS][MAX_LINE];
	int  count[MAX_CLIENTS];
	char out[BUF_SIZE], piece[MAX_LINE + 16];
	int  nseen = 0, i, j;

	for (i = 0; i < MAX_CLIENTS; i++) {
		if (clients[i].fd < 0 || !clients[i].authenticated) continue;
		for (j = 0; j < nseen; j++)
			if (strcmp(seen[j], clients[i].channel) == 0) break;
		if (j == nseen) {                       /* a channel not seen yet */
			strncpy(seen[nseen], clients[i].channel, MAX_LINE - 1);
			seen[nseen][MAX_LINE - 1] = '\0';
			count[nseen] = 1;
			nseen++;
		} else {
			count[j]++;
		}
	}

	strcpy(out, "CHANNELS:");
	for (j = 0; j < nseen; j++) {
		snprintf(piece, sizeof(piece), " %s(%d)", seen[j], count[j]);
		if (strlen(out) + strlen(piece) + 2 < BUF_SIZE)
			strcat(out, piece);
	}
	strcat(out, "\n");
	reply(c->fd, out);
}

/* F14: CRYPTO_CONFIG (admin) -- report every crypto parameter in one line: the
 * server-wide active cipher, THIS session's cipher, the DH group, the Toy RSA
 * keypair, the MAC method and the framing. This is the manager's "consult all
 * configuration parameters". */
void cmd_crypto_config(struct client *c)
{
	char out[BUF_SIZE];

	if (!c->is_admin) {
		reply(c->fd, "FAIL Admin privileges required.\n");
		return;
	}
	snprintf(out, sizeof(out),
	    "CONFIG active_symmetric=%s session_symmetric=%s | DH p=%llu g=%llu | "
	    "RSA e=%llu n=%llu d=%llu | MAC=FNV-1a-16(keyed) | framing=length-prefixed\n",
	    active_cipher == CIPHER_XOR ? "XOR-keystream" : "Caesar",
	    c->cipher == CIPHER_XOR ? "XOR-keystream" : "Caesar",
	    dh_modulus(), dh_generator(), rsa_e(), rsa_n(), rsa_d());
	reply(c->fd, out);
}

/* F14: SET_CIPHER <caesar|xor> (admin) -- choose the symmetric method NEW
 * sessions negotiate at their handshake ("configure the cryptographic methods
 * used"). Existing sessions keep the cipher they already agreed on, so live
 * connections never desynchronise. */
void cmd_set_cipher(struct client *c, char *arg)
{
	char method[32];

	if (!c->is_admin) {
		reply(c->fd, "FAIL Admin privileges required.\n");
		return;
	}
	if (sscanf(arg, "%31s", method) != 1) {
		reply(c->fd, "FAIL Usage: SET_CIPHER <caesar|xor>\n");
		return;
	}
	if (strcmp(method, "caesar") == 0) {
		active_cipher = CIPHER_CAESAR;
		reply(c->fd, "OK New sessions will use Caesar.\n");
	} else if (strcmp(method, "xor") == 0) {
		active_cipher = CIPHER_XOR;
		reply(c->fd, "OK New sessions will use XOR-keystream.\n");
	} else {
		reply(c->fd, "FAIL Unknown cipher (caesar | xor).\n");
	}
}

/* F13: RSA_DEMO <text> -- show the asymmetric method per character: the public
 * key (e,n) turns each byte into a number, the private key (d) recovers it.
 * Bounded to one client read. */
void cmd_rsa_demo(struct client *c, char *text)
{
	char out[BUF_SIZE], piece[32];
	int  i, len = (int)strlen(text);

	if (len == 0) {
		reply(c->fd, "FAIL Usage: RSA_DEMO <text>\n");
		return;
	}
	if (len > 32) len = 32;          /* keep the reply within one read */
	snprintf(out, sizeof(out), "RSA cipher (e=%llu,n=%llu):", rsa_e(), rsa_n());
	for (i = 0; i < len; i++) {
		snprintf(piece, sizeof(piece), " %llu", rsa_encrypt_char((unsigned char)text[i]));
		if (strlen(out) + strlen(piece) + 16 < BUF_SIZE) strcat(out, piece);
	}
	strcat(out, " -> decrypt: \"");
	for (i = 0; i < len; i++) {
		unsigned long long ct = rsa_encrypt_char((unsigned char)text[i]);
		snprintf(piece, sizeof(piece), "%c", (int)rsa_decrypt_char(ct));
		if (strlen(out) + 4 < BUF_SIZE) strcat(out, piece);
	}
	strcat(out, "\"\n");
	reply(c->fd, out);
}

/* F15: WHO -- list everyone currently in the caller's channel (admins marked).
 * A quick "who's here" for the live chat. */
void cmd_who(struct client *c)
{
	char out[BUF_SIZE], piece[MAX_LINE + 8];
	int  i, count = 0;

	snprintf(out, sizeof(out), "WHO %s:", c->channel);
	for (i = 0; i < MAX_CLIENTS; i++) {
		if (clients[i].fd >= 0 && clients[i].authenticated &&
		    strcmp(clients[i].channel, c->channel) == 0) {
			snprintf(piece, sizeof(piece), " %s%s", clients[i].user,
			         clients[i].is_admin ? "(admin)" : "");
			if (strlen(out) + strlen(piece) + 2 < BUF_SIZE) strcat(out, piece);
			count++;
		}
	}
	if (count == 0) strcat(out, " (empty)");
	strcat(out, "\n");
	reply(c->fd, out);
}

/* Accumulates raw bytes for one client and dispatches every complete,
 * '\n'-terminated command it can find. With select() a single recv() may
 * carry half a line, exactly one, or several at once -- this per-client
 * buffer turns that byte stream back into discrete commands. A line longer
 * than the buffer is dropped and the stream resynchronises at the next '\n'. */
void feed_client(int slot, const char *data, int len)
{
	struct client *c = &clients[slot];
	unsigned char  plain[BUF_SIZE * 2];
	char           line[BUF_SIZE];
	char          *nl;
	int            avail, copy, rest, n;

	/* append the raw bytes (overflow guard: drop the partial and resync) */
	avail = (int)sizeof(c->inbuf) - c->inlen;
	if (len > avail) {
		c->inlen = 0;
		avail = (int)sizeof(c->inbuf);
		if (len > avail) len = avail;
	}
	memcpy(c->inbuf + c->inlen, data, len);
	c->inlen += len;

	/* pull out every complete message the buffer now holds */
	for (;;) {
		if (!c->crypto_ready) {
			/* handshake phase: plaintext, '\n'-terminated lines */
			nl = memchr(c->inbuf, '\n', c->inlen);
			if (nl == NULL) break;          /* wait for the rest of the line */
			copy = (int)(nl - c->inbuf);
			if (copy >= (int)sizeof(line)) copy = sizeof(line) - 1;
			memcpy(line, c->inbuf, copy);
			line[copy] = '\0';
			rest = c->inlen - (int)(nl - c->inbuf) - 1;
			memmove(c->inbuf, nl + 1, rest);
			c->inlen = rest;
			rtrim(line);
			handle_handshake_line(slot, line);
		} else {
			/* encrypted phase: a length-prefixed frame -> plaintext command */
			n = frame_take((unsigned char *)c->inbuf, &c->inlen,
			               plain, (int)sizeof(plain) - 1, c->key, c->cipher);
			if (n == -1) break;             /* frame not fully arrived yet */
			if (n == -2) {                  /* MAC mismatch: reject, stay in sync */
				printf("[server] integrity check failed (fd=%d): rejected\n", c->fd);
				fflush(stdout);
				reply(c->fd, "ERR Integrity check failed (message rejected).\n");
				continue;
			}
			plain[n] = '\0';
			handle_line(slot, (char *)plain);
		}
		if (clients[slot].fd < 0) return;   /* QUIT/disconnect freed the slot */
	}
}

/* Per-line state machine -- the single-process heir of Phase 2's
 * process_client(). An unauthenticated connection may only LOGIN/REGISTER;
 * once logged in it gets real-time chat (MSG) plus the Phase 2 command set.
 * QUIT (or a dropped connection, handled in main) closes the slot. */
void handle_line(int slot, char *line)
{
	struct client *c = &clients[slot];
	int   was_auth = c->authenticated;
	char  note[BUF_SIZE];

	rtrim(line);
	if (line[0] == '\0') return;   /* ignore empty lines */

	if (!c->authenticated) {
		if (strncmp(line, "LOGIN ", 6) == 0) {
			c->authenticated = handle_login(c->fd, line + 6, c->user, &c->is_admin);
			/* a fresh login lands in the default channel and is announced
			 * live to whoever is already there -- a broadcast triggered by
			 * an event other than a chat message (pure F9 push). */
			if (!was_auth && c->authenticated) {
				strncpy(c->channel, DEFAULT_CHANNEL, MAX_LINE - 1);
				c->channel[MAX_LINE - 1] = '\0';
				snprintf(note, sizeof(note), "*** %s joined %s ***\n",
				         c->user, c->channel);
				channel_push(c->channel, note, c->fd);
			}
		} else if (strncmp(line, "REGISTER ", 9) == 0) {
			handle_register(c->fd, line + 9);
		} else {
			reply(c->fd, "FAIL Not authenticated. LOGIN or REGISTER first.\n");
		}
		return;
	}

	if (strcmp(line, "QUIT") == 0 || strcmp(line, "quit") == 0) {
		log_auth("LOGOUT", c->user, "");
		reply(c->fd, "BYE\n");
		printf("[server] '%s' disconnected (QUIT)\n", c->user);
		fflush(stdout);
		remove_client(slot);
		return;
	}

	/* F9 real-time chat: a plain line typed into the current channel */
	if (strncmp(line, "MSG ", 4) == 0) {
		cmd_msg(c, line + 4);
		return;
	}

	/* F10 multi-channel: change channel / list the active ones */
	if (strncmp(line, "JOIN ", 5) == 0) {
		cmd_join(c, line + 5);
		return;
	}
	if (strcmp(line, "LIST_CHANNELS") == 0) {
		cmd_list_channels(c);
		return;
	}

	/* F13/F14 crypto admin commands */
	if (strcmp(line, "CRYPTO_CONFIG") == 0) {
		cmd_crypto_config(c);
		return;
	}
	if (strncmp(line, "SET_CIPHER ", 11) == 0) {
		cmd_set_cipher(c, line + 11);
		return;
	}
	if (strncmp(line, "RSA_DEMO ", 9) == 0) {
		cmd_rsa_demo(c, line + 9);
		return;
	}
	if (strcmp(line, "WHO") == 0) {
		cmd_who(c);
		return;
	}

	/* everything else stays the Phase 2 request-response command set */
	handle_command(c->fd, line, c->user, c->is_admin);
}

/* F3 (kept from Phase 1) + F8: LOGIN <user> <pass>
 * The admin role comes from the optional third field in users.txt
 * ("user:pass:admin") -- data-driven, nothing hard-coded in the binary. */
int handle_login(int fd, char *args, char *username_out, int *is_admin)
{
	char user[MAX_LINE], pass[MAX_LINE], out[BUF_SIZE];
	int  admin = 0;

	/* %255s width-bounds both fields against oversized input */
	if (sscanf(args, "%255s %255s", user, pass) != 2) {
		reply(fd, "FAIL Usage: LOGIN <user> <pass>\n");
		return 0;
	}

	if (check_credentials(user, pass, &admin)) {
		strncpy(username_out, user, MAX_LINE - 1);
		username_out[MAX_LINE - 1] = '\0';
		*is_admin = admin;
		log_auth("LOGIN_OK", user, admin ? "role=admin" : "");
		snprintf(out, BUF_SIZE, "OK Welcome, %s%s\n", user, admin ? " (admin)" : "");
		reply(fd, out);
		printf("[server] '%s' authenticated%s\n", user, admin ? " (ADMIN)" : "");
		fflush(stdout);
		return 1;
	}

	/* F7: an account that exists but is still pending gets a specific
	 * answer, so the user knows the login is refused by policy, not typo */
	if (find_user_line(PENDING_FILE, user, NULL)) {
		log_auth("LOGIN_FAIL", user, "reason=pending_approval");
		reply(fd, "FAIL Account waiting for admin approval.\n");
		return 0;
	}

	log_auth("LOGIN_FAIL", user, "reason=bad_credentials");
	reply(fd, "FAIL Invalid credentials.\n");
	return 0;
}

/* F6: REGISTER <user> <pass>
 * New accounts are written to pending_users.txt, NOT users.txt --
 * they cannot log in until an admin APPROVEs them (F7). */
void handle_register(int fd, char *args)
{
	char  user[MAX_LINE], pass[MAX_LINE];
	FILE *f;

	if (sscanf(args, "%255s %255s", user, pass) != 2) {
		reply(fd, "FAIL Usage: REGISTER <user> <pass>\n");
		return;
	}

	/* ':' is the field separator of both user files; allowing it in a
	 * name or password would corrupt the database format */
	if (strchr(user, ':') != NULL || strchr(pass, ':') != NULL) {
		reply(fd, "FAIL Character ':' not allowed in username or password.\n");
		return;
	}

	/* duplicates are checked in BOTH files: approved and pending */
	if (find_user_line(USERS_FILE, user, NULL)) {
		log_auth("REGISTER_FAIL", user, "reason=username_taken");
		reply(fd, "FAIL Username already exists.\n");
		return;
	}
	if (find_user_line(PENDING_FILE, user, NULL)) {
		log_auth("REGISTER_FAIL", user, "reason=already_pending");
		reply(fd, "FAIL Registration already waiting for approval.\n");
		return;
	}

	f = fopen(PENDING_FILE, "a");
	if (f == NULL) {
		reply(fd, "FAIL Internal error.\n");
		return;
	}
	fprintf(f, "%s:%s\n", user, pass);
	fclose(f);

	log_auth("REGISTER", user, "status=pending");
	reply(fd, "OK Registered. Waiting for admin approval.\n");
	printf("[server] '%s' registered (pending)\n", user);
	fflush(stdout);
}

/* Post-login command dispatcher (F4 commands kept, F5/F7/F8 added).
 * Unknown commands answer ERR but keep the session open. */
void handle_command(int fd, char *buffer, char *username, int is_admin)
{
	char out[BUF_SIZE];

	if (strncmp(buffer, "ECHO ", 5) == 0) {
		snprintf(out, BUF_SIZE, "ECHO_RESP %s\n", buffer + 5);
		reply(fd, out);

	} else if (strcmp(buffer, "ECHO") == 0) {
		reply(fd, "ECHO_RESP\n");

	} else if (strcmp(buffer, "GET_INFO") == 0) {
		cmd_get_info(fd);

	} else if (strcmp(buffer, "LIST_ALL") == 0) {
		cmd_list_all(fd);

	} else if (strncmp(buffer, "SEND ", 5) == 0) {
		cmd_send(fd, buffer + 5, username);

	} else if (strcmp(buffer, "CHECK_INBOX") == 0) {
		cmd_check_inbox(fd, username);

	} else if (strncmp(buffer, "APPROVE ", 8) == 0) {
		cmd_approve(fd, buffer + 8, username, is_admin);

	} else if (strncmp(buffer, "DELETE_USER ", 12) == 0) {
		cmd_delete_user(fd, buffer + 12, username, is_admin);

	} else if (strcmp(buffer, "HISTORY") == 0) {
		cmd_history(fd, username, is_admin);

	} else {
		reply(fd, "ERR Unknown command "
		          "(ECHO | GET_INFO | LIST_ALL | SEND | CHECK_INBOX | APPROVE"
		          " | DELETE_USER | HISTORY | MSG | JOIN | LIST_CHANNELS | QUIT)\n");
	}
}

/* F4 (extended): version, uptime, approved users and pending count */
void cmd_get_info(int fd)
{
	char out[BUF_SIZE];
	long uptime = (long)(time(NULL) - server_start_time);

	snprintf(out, BUF_SIZE,
	         "INFO version=\"%s\" uptime=%lds users=%d pending=%d\n",
	         VERSION, uptime, count_lines(USERS_FILE), count_lines(PENDING_FILE));
	reply(fd, out);
}

/* F5: LIST_ALL -- one line with every approved username */
void cmd_list_all(int fd)
{
	FILE *f;
	char  line[MAX_LINE], out[BUF_SIZE];
	char *sep;

	f = fopen(USERS_FILE, "r");
	if (f == NULL) {
		reply(fd, "FAIL Cannot read user list.\n");
		return;
	}

	strcpy(out, "USERS:");
	while (fgets(line, MAX_LINE, f) != NULL) {
		rtrim(line);
		if (line[0] == '\0' || line[0] == '#') continue;
		sep = strchr(line, ':');
		if (sep == NULL) continue;
		*sep = '\0';                       /* keep only the username field */
		if (strlen(out) + strlen(line) + 3 < BUF_SIZE) {   /* +3: ' ', '\n', NUL */
			strcat(out, " ");
			strcat(out, line);
		}
	}
	fclose(f);

	strcat(out, "\n");
	reply(fd, out);
}

/* F5: SEND <user> <message> -- store-and-forward.
 * The message is appended to messages.txt and delivered only when the
 * recipient runs CHECK_INBOX. The recipient must be a real account. */
void cmd_send(int fd, char *args, char *from)
{
	char  to[MAX_LINE], msg[BUF_SIZE], out[BUF_SIZE];
	FILE *f;

	/* %1000[^\n] takes the rest of the line: messages may contain spaces */
	if (sscanf(args, "%255s %1000[^\n]", to, msg) != 2) {
		reply(fd, "FAIL Usage: SEND <user> <message>\n");
		return;
	}

	if (!find_user_line(USERS_FILE, to, NULL)) {
		reply(fd, "FAIL Unknown user.\n");
		return;
	}

	f = fopen(MESSAGES_FILE, "a");
	if (f == NULL) {
		reply(fd, "FAIL Internal error.\n");
		return;
	}
	/* "to" goes first so CHECK_INBOX can filter on the first field;
	 * the text is last so it may freely contain ':' characters.
	 * Known limitation of the fork + flat-file model: an append that
	 * lands exactly during a concurrent CHECK_INBOX rewrite can be lost
	 * (no file locking in Phase 2). The single-process select() server
	 * of Phase 3 removes cross-process file races by design. */
	fprintf(f, "%s:%s:%s\n", to, from, msg);
	fclose(f);

	/* messages.txt is consumed by CHECK_INBOX (deliver-once); also record
	 * the message in the permanent, admin-only history (see log_message) */
	log_message(to, from, msg);

	snprintf(out, BUF_SIZE, "OK Message stored for '%s'.\n", to);
	reply(fd, out);
}

/* F5: CHECK_INBOX -- deliver-once semantics.
 * Lines for this user are sent and removed; every other line is copied
 * to a temp file which then atomically replaces messages.txt, so the
 * file is never left half-written.
 *
 * The whole reply is sent with ONE write() so the client gets it in a
 * single read(). A message that would overflow that reply stays stored
 * and is delivered on the next CHECK_INBOX. */
void cmd_check_inbox(int fd, char *username)
{
	FILE *f, *tmp;
	char  line[BUF_SIZE], keep[BUF_SIZE], body[BUF_SIZE], out[BUF_SIZE + 64];
	char *to, *from, *text;
	int   count = 0;

	char tmp_path[MAX_LINE];

	f = fopen(MESSAGES_FILE, "r");
	if (f == NULL) {                        /* no file = nothing ever sent */
		reply(fd, "INBOX 0 message(s).\n");
		return;
	}
	/* per-process temp name: two children running CHECK_INBOX at the
	 * same time must never truncate each other's scratch file */
	snprintf(tmp_path, sizeof(tmp_path), "%s.%d.tmp", MESSAGES_FILE, (int)getpid());
	tmp = fopen(tmp_path, "w");
	if (tmp == NULL) {
		fclose(f);
		reply(fd, "FAIL Internal error.\n");
		return;
	}

	body[0] = '\0';
	while (fgets(line, BUF_SIZE, f) != NULL) {
		strcpy(keep, line);                 /* untouched copy: strtok mutates */
		rtrim(line);
		to   = strtok(line, ":");
		from = strtok(NULL, ":");
		text = strtok(NULL, "");            /* rest of line, ':' allowed inside */

		/* fit check counts the WHOLE reply: header (<=32) + body so far
		 * + "  From " + ": " + "\n" (10) + this message. The total must
		 * stay under the client's single 1023-byte read, otherwise the
		 * unread tail would desync every later request-response pair. */
		if (to && from && text && strcmp(to, username) == 0 &&
		    strlen(body) + strlen(from) + strlen(text) + 10 < BUF_SIZE - 32) {
			strcat(body, "  From ");
			strcat(body, from);
			strcat(body, ": ");
			strcat(body, text);
			strcat(body, "\n");
			count++;
		} else {
			fputs(keep, tmp);               /* not ours / no space: stays stored */
		}
	}
	fclose(f);
	fclose(tmp);
	remove(MESSAGES_FILE);
	rename(tmp_path, MESSAGES_FILE);

	snprintf(out, sizeof(out), "INBOX %d message(s).\n%s", count, body);
	reply(fd, out);
}

/* F7: APPROVE <user> (admin only) -- moves the account from
 * pending_users.txt into users.txt.
 * Order matters: copy into users.txt FIRST, remove from pending after.
 * If the server dies in between, the worst case is a leftover pending
 * line -- never a lost account. */
void cmd_approve(int fd, char *args, char *admin_name, int is_admin)
{
	char  target[MAX_LINE], pending_line[MAX_LINE];
	char  out[BUF_SIZE], detail[MAX_LINE + 16];
	FILE *f;

	if (!is_admin) {
		reply(fd, "FAIL Admin privileges required.\n");
		return;
	}
	if (sscanf(args, "%255s", target) != 1) {
		reply(fd, "FAIL Usage: APPROVE <user>\n");
		return;
	}
	if (!find_user_line(PENDING_FILE, target, pending_line)) {
		reply(fd, "FAIL No pending registration for that user.\n");
		return;
	}

	f = fopen(USERS_FILE, "a");
	if (f == NULL) {
		reply(fd, "FAIL Internal error.\n");
		return;
	}
	fprintf(f, "%s\n", pending_line);       /* the stored "user:pass" line */
	fclose(f);
	remove_user_line(PENDING_FILE, target);

	snprintf(detail, sizeof(detail), "target=%s", target);
	log_auth("APPROVE", admin_name, detail);
	snprintf(out, BUF_SIZE, "OK User '%s' approved.\n", target);
	reply(fd, out);
	printf("[server] '%s' approved '%s'\n", admin_name, target);
	fflush(stdout);
}

/* F8: DELETE_USER <name> (admin only) -- removes the account from
 * users.txt and confirms. The admin cannot delete their own account,
 * otherwise the system would be left without an administrator. */
void cmd_delete_user(int fd, char *args, char *admin_name, int is_admin)
{
	char target[MAX_LINE], out[BUF_SIZE], detail[MAX_LINE + 16];

	if (!is_admin) {
		reply(fd, "FAIL Admin privileges required.\n");
		return;
	}
	if (sscanf(args, "%255s", target) != 1) {
		reply(fd, "FAIL Usage: DELETE_USER <user>\n");
		return;
	}
	if (strcmp(target, admin_name) == 0) {
		reply(fd, "FAIL Cannot delete your own account.\n");
		return;
	}
	if (!remove_user_line(USERS_FILE, target)) {
		reply(fd, "FAIL No such user.\n");
		return;
	}

	/* deleting an account also purges its other traces: a stale pending
	 * entry and the undelivered mail addressed to it -- otherwise a
	 * future account registered under the same name would inherit the
	 * deleted user's private messages */
	remove_user_line(PENDING_FILE, target);
	purge_messages_for(target);

	snprintf(detail, sizeof(detail), "target=%s", target);
	log_auth("DELETE_USER", admin_name, detail);
	snprintf(out, BUF_SIZE, "OK User '%s' deleted.\n", target);
	reply(fd, out);
	printf("[server] '%s' deleted '%s'\n", admin_name, target);
	fflush(stdout);
}

/* Verifies user:pass against users.txt and reads the optional role
 * field: "user:pass" = normal user, "user:pass:admin" = administrator. */
int check_credentials(char *user, char *pass, int *is_admin)
{
	FILE *f;
	char  line[MAX_LINE];
	char *sep, *role;
	int   ok = 0;

	*is_admin = 0;

	f = fopen(USERS_FILE, "r");
	if (f == NULL) {
		printf("[server] cannot open %s\n", USERS_FILE);
		fflush(stdout);
		return 0;
	}

	while (fgets(line, MAX_LINE, f) != NULL) {
		rtrim(line);
		if (line[0] == '\0' || line[0] == '#') continue;

		sep = strchr(line, ':');
		if (sep == NULL) continue;
		*sep = '\0';                        /* line = username field */
		if (strcmp(line, user) != 0) continue;

		role = strchr(sep + 1, ':');        /* optional third field */
		if (role != NULL) *role = '\0';     /* sep+1 = password field */

		if (strcmp(sep + 1, pass) == 0) {
			ok = 1;
			*is_admin = (role != NULL && strcmp(role + 1, "admin") == 0);
		}
		break;                              /* username found: stop either way */
	}

	fclose(f);
	return ok;
}

/* Searches <path> for the line whose username (first ':'-field) equals
 * <user>. Returns 1 if found; copies the full line into line_out when
 * line_out is not NULL. Used for duplicate checks, recipient validation
 * and the APPROVE copy. */
int find_user_line(const char *path, const char *user, char *line_out)
{
	FILE *f;
	char  line[MAX_LINE], full[MAX_LINE];
	char *sep;
	int   found = 0;

	f = fopen(path, "r");
	if (f == NULL) return 0;

	while (fgets(line, MAX_LINE, f) != NULL) {
		rtrim(line);
		if (line[0] == '\0' || line[0] == '#') continue;
		strcpy(full, line);                 /* keep the line before cutting it */
		sep = strchr(line, ':');
		if (sep == NULL) continue;
		*sep = '\0';
		if (strcmp(line, user) == 0) {
			found = 1;
			if (line_out != NULL) strcpy(line_out, full);
			break;
		}
	}

	fclose(f);
	return found;
}

/* Removes the line belonging to <user> from <path> by rewriting the
 * file through a temp copy + rename, so a crash can never leave the
 * database half-written. Returns 1 if a line was actually removed. */
int remove_user_line(const char *path, const char *user)
{
	FILE *f, *tmp;
	char  line[MAX_LINE], full[MAX_LINE], tmp_path[MAX_LINE];
	char *sep;
	int   removed = 0;

	/* per-process temp name (see cmd_check_inbox): concurrent children
	 * must never share the same scratch file */
	snprintf(tmp_path, sizeof(tmp_path), "%s.%d.tmp", path, (int)getpid());

	f = fopen(path, "r");
	if (f == NULL) return 0;
	tmp = fopen(tmp_path, "w");
	if (tmp == NULL) {
		fclose(f);
		return 0;
	}

	while (fgets(line, MAX_LINE, f) != NULL) {
		strcpy(full, line);
		rtrim(line);
		sep = strchr(line, ':');
		if (line[0] != '\0' && line[0] != '#' && sep != NULL) {
			*sep = '\0';
			if (!removed && strcmp(line, user) == 0) {
				removed = 1;                /* skip the line = delete it */
				continue;
			}
		}
		fputs(full, tmp);
	}
	fclose(f);
	fclose(tmp);

	if (removed) {
		remove(path);
		rename(tmp_path, path);
	} else {
		remove(tmp_path);                   /* nothing changed: discard copy */
	}
	return removed;
}

/* Drops every stored message addressed to <user>. Called by
 * DELETE_USER so undelivered mail dies with the account instead of
 * being delivered to whoever registers the same name later. Same
 * temp-copy + rename pattern as remove_user_line. */
void purge_messages_for(const char *user)
{
	FILE *f, *tmp;
	char  line[BUF_SIZE], keep[BUF_SIZE], tmp_path[MAX_LINE];
	char *to;

	f = fopen(MESSAGES_FILE, "r");
	if (f == NULL) return;                  /* no messages file: nothing to purge */
	snprintf(tmp_path, sizeof(tmp_path), "%s.%d.tmp", MESSAGES_FILE, (int)getpid());
	tmp = fopen(tmp_path, "w");
	if (tmp == NULL) {
		fclose(f);
		return;
	}

	while (fgets(line, BUF_SIZE, f) != NULL) {
		strcpy(keep, line);                 /* strtok mutates: keep a copy */
		rtrim(line);
		to = strtok(line, ":");
		if (to != NULL && strcmp(to, user) == 0)
			continue;                       /* addressed to deleted user: drop */
		fputs(keep, tmp);
	}
	fclose(f);
	fclose(tmp);
	remove(MESSAGES_FILE);
	rename(tmp_path, MESSAGES_FILE);
}

/* Counts the valid (non-comment, non-empty) lines of a user file.
 * Used by GET_INFO for both users.txt and pending_users.txt. */
int count_lines(const char *path)
{
	FILE *f;
	char  line[MAX_LINE];
	int   c = 0;

	f = fopen(path, "r");
	if (f == NULL) return 0;

	while (fgets(line, MAX_LINE, f) != NULL) {
		rtrim(line);
		if (line[0] != '\0' && line[0] != '#') c++;
	}

	fclose(f);
	return c;
}

/* Appends a timestamped entry to auth.log (AAA Accounting, kept from
 * Phase 1 and extended with the Phase 2 events REGISTER / APPROVE /
 * DELETE_USER). Append mode: history survives server restarts. */
void log_auth(const char *event, const char *user, const char *detail)
{
	FILE      *f;
	time_t     now;
	struct tm *tm_info;
	char       ts[32];

	now     = time(NULL);
	tm_info = localtime(&now);
	strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm_info);   /* ISO 8601 */

	f = fopen(LOG_FILE, "a");
	if (f == NULL) return;                  /* logging must never kill the server */
	fprintf(f, "[%s] %-12s user=%-20s %s\n", ts, event, user, detail);
	fclose(f);
}

/* Appends every delivered SEND to an append-only message history, exactly
 * parallel to log_auth/auth.log. Because messages.txt is consumed by
 * CHECK_INBOX (deliver-once), without this file there would be no lasting
 * record at all; this gives the administrator the permanent history that
 * the brief's "Administrative Control" section asks for. Same timestamp
 * format as auth.log; append mode so it survives restarts. */
void log_message(const char *to, const char *from, const char *text)
{
	FILE      *f;
	time_t     now;
	struct tm *tm_info;
	char       ts[32];

	now     = time(NULL);
	tm_info = localtime(&now);
	strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm_info);   /* ISO 8601 */

	f = fopen(HISTORY_FILE, "a");
	if (f == NULL) return;                  /* history is best-effort, never fatal */
	fprintf(f, "[%s] %s -> %s: %s\n", ts, from, to, text);
	fclose(f);
}

/* F8 extra: HISTORY (admin only) -- the administrator's read-only view of
 * the message history recorded by log_message(). Unlike CHECK_INBOX it
 * deletes nothing; it is an audit of who messaged whom. The reply is
 * bounded to one client read (same rule as CHECK_INBOX): if the history
 * is larger than fits, the entries that fit are shown and the true total
 * is still reported, so the request-response protocol never desyncs. */
void cmd_history(int fd, char *admin_name, int is_admin)
{
	FILE *f;
	char  line[BUF_SIZE], body[BUF_SIZE], out[BUF_SIZE + 64];
	int   total = 0, shown = 0;

	if (!is_admin) {
		reply(fd, "FAIL Admin privileges required.\n");
		return;
	}

	f = fopen(HISTORY_FILE, "r");
	if (f == NULL) {                        /* no file = nothing ever sent */
		reply(fd, "HISTORY 0 message(s).\n");
		return;
	}

	body[0] = '\0';
	while (fgets(line, BUF_SIZE, f) != NULL) {
		rtrim(line);
		if (line[0] == '\0') continue;
		total++;
		/* keep header + body under one client read (header reserve = 48) */
		if (strlen(body) + strlen(line) + 4 < BUF_SIZE - 48) {
			strcat(body, "  ");
			strcat(body, line);
			strcat(body, "\n");
			shown++;
		}
	}
	fclose(f);

	log_auth("HISTORY", admin_name, "");    /* account who viewed the history */
	snprintf(out, sizeof(out), "HISTORY %d message(s) (showing %d):\n%s",
	         total, shown, body);
	reply(fd, out);
}

/* Single exit point for every protocol answer. Once the handshake is done,
 * the reply goes out length-prefixed and Caesar-encrypted under THIS client's
 * session key; during the handshake (or for an unknown fd) it goes in clear.
 * Every cmd_* calls reply(fd, "...") exactly as in Phase 2 -- the framing and
 * encryption are hidden entirely here, so no command code had to change. */
void reply(int fd, const char *s)
{
	int i = slot_for_fd(fd);

	if (i >= 0 && clients[i].crypto_ready) {
		unsigned char wire[BUF_SIZE * 2 + 2];
		int n = frame_build(wire, (int)sizeof(wire),
		                    (const unsigned char *)s, (int)strlen(s),
		                    clients[i].key, clients[i].cipher);
		if (n > 0) write(fd, wire, n);
	} else {
		write(fd, s, strlen(s));
	}
}

/* Strips trailing CR/LF so Unix (\n) and Windows (\r\n) input both work. */
void rtrim(char *s)
{
	int n = strlen(s);
	while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) {
		s[n - 1] = '\0';
		n--;
	}
}

void erro(char *msg)
{
	printf("Error: %s\n", msg);
	exit(-1);
}
