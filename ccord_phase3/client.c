/* gcc -Wall -o client client.c  |  ./client <host> [port] */

#include <stdio.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/select.h>
#include <signal.h>
#include <time.h>
#include "crypto.h"

#define DEFAULT_PORT	9000
#define BUF_SIZE	1024

/* Raw stdin line buffer. The F9 command loop uses select() on fd 0, so the
 * client must NOT read stdin through stdio (fgets): fgets buffers ahead and
 * would pull bytes out of the kernel where select() can no longer see them,
 * stranding piped input ("printf ... | ./client"). Instead we read() fd 0
 * ourselves and split lines here -- the same approach the server uses on its
 * client sockets. */
char in_buf[BUF_SIZE * 2];
int  in_len = 0;

/* Session crypto state, established by the DH handshake right after connect.
 * Until then the wire is plaintext (the handshake itself); afterwards every
 * message is a length-prefixed, Caesar-encrypted frame. sock_buf reassembles
 * those frames from the byte stream, just as in_buf does for stdin. */
unsigned char sess_key    = 0;
int           sess_ready  = 0;
int           sess_cipher = 0;   /* symmetric method from the handshake (0=Caesar) */
int           debug_mode  = 0;   /* F15: /debug prints raw ciphertext frames in hex */
unsigned char sock_buf[BUF_SIZE * 3];
int           sock_len = 0;

void erro(char *msg);
int  read_line(char *buf, int max);
int  stdin_pop_line(char *line, int max);
void send_user_line(int fd, char *line);
void send_enc(int fd, const char *s);
int  recv_frame_blocking(int fd, char *out, int outmax);
void rtrim(char *s);

int main(int argc, char *argv[]) {
	char endServer[100];
	int  port, fd, n;
	struct sockaddr_in addr;
	struct hostent *hostPtr;
	char user[128], pass[128];
	/* buf must hold the server's largest single-write reply
	 * (CHECK_INBOX builds up to BUF_SIZE + 64 bytes) */
	char buf[BUF_SIZE + 64], out[BUF_SIZE];
	int  is_admin = 0;

	if (argc < 2 || argc > 3) {
		printf("Usage: %s <host> [port]\n", argv[0]);
		exit(-1);
	}
	/* snprintf bounds the copy: argv[1] length is user-controlled and
	 * a plain strcpy would overflow endServer[100] */
	snprintf(endServer, sizeof(endServer), "%s", argv[1]);
	port = (argc == 3) ? atoi(argv[2]) : DEFAULT_PORT;

	/* gethostbyname() resolves hostnames ("localhost") and IP strings alike */
	if ((hostPtr = gethostbyname(endServer)) == 0)
		erro("could not resolve host");

	bzero((void *) &addr, sizeof(addr));
	addr.sin_family      = AF_INET;
	addr.sin_addr.s_addr = ((struct in_addr *)(hostPtr->h_addr))->s_addr;
	addr.sin_port        = htons((short) port);   /* network byte order */

	if ((fd = socket(AF_INET, SOCK_STREAM, 0)) == -1)
		erro("socket");
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
		erro("Connect");

	/* like the server: ignore SIGPIPE so a write() to a socket the peer
	 * already closed returns -1 instead of killing the client */
	signal(SIGPIPE, SIG_IGN);

	printf("\n");
	printf("  ================================================\n");
	printf("       ____ ____              _                    \n");
	printf("      / ___|___ \\  ___  _ __ | |_                 \n");
	printf("     | |     __) |/ _ \\| '_ \\| __|                \n");
	printf("     | |___ / __/| (_) | | | | |_                 \n");
	printf("      \\____|_____|\\___/|_| |_|\\__|                \n");
	printf("                                                   \n");
	printf("         The C-Cord Network  (Phase 3)             \n");
	printf("  ================================================\n");
	printf("  Connected to %s:%d\n", endServer, port);
	printf("  ================================================\n\n");

	/* ---------- F12: Diffie-Hellman handshake (in clear) ----------
	 * The server greets with "DH <p> <g> <serverPub>"; we pick a private
	 * secret, send our public value, and both sides derive the same Caesar
	 * key. From here on every byte on the socket is encrypted and framed. */
	{
		unsigned long long p, spub, secret, r;
		char hs[160];
		int  hn = 0;
		char ch;

		while (hn < (int)sizeof(hs) - 1) {        /* read the greeting line */
			if (read(fd, &ch, 1) <= 0)
				erro("handshake interrupted");
			if (ch == '\n') break;
			hs[hn++] = ch;
		}
		hs[hn] = '\0';
		/* %*llu discards g (fixed in crypto.c); the trailing %d is the cipher */
		if (sscanf(hs, "DH %llu %*llu %llu %d", &p, &spub, &sess_cipher) < 2) {
			printf("  [client] unexpected reply: %s\n", hs);
			close(fd);
			exit(1);
		}
		srand((unsigned int)(time(NULL) ^ getpid()));
		r = ((unsigned long long)rand() << 16) ^ (unsigned long long)rand();
		secret = 2 + (r % (p - 3));
		snprintf(out, BUF_SIZE, "DH %llu\n", dh_public(secret));
		write(fd, out, strlen(out));              /* our public value, in clear */
		sess_key = dh_derive_key(dh_shared(spub, secret));
		sess_ready = 1;
		printf("  \033[32m[client] secure channel established (DH).\033[0m\n\n");
	}

	/* ---------- F3/F6: menu of LOGIN / REGISTER ----------
	 * The client builds the protocol request (LOGIN <u> <p> or
	 * REGISTER <u> <p>); the server answers OK / FAIL.  After a
	 * successful REGISTER the user returns to this menu, because the
	 * new account still needs admin approval (F7) before LOGIN works. */
	int auth_ok = 0;
	while (!auth_ok) {
		char choice[10];
		printf("  \033[1mMain menu\033[0m\n");
		printf("    [1] Log in\n");
		printf("    [2] Create account\n");
		printf("    [0] Quit\n");
		printf("  C-cord > ");
		fflush(stdout);
		if (!read_line(choice, sizeof(choice))) {
			close(fd);            /* stdin closed during the menu: leave */
			exit(0);
		}

		if (strcmp(choice, "0") == 0) {
			printf("  Disconnecting...\n");
			close(fd);
			exit(0);
		}
		if (strcmp(choice, "1") != 0 && strcmp(choice, "2") != 0) {
			printf("  Invalid option.\n\n");
			continue;
		}

		printf("  username: ");
		fflush(stdout);
		read_line(user, sizeof(user));
		printf("  password: ");
		fflush(stdout);
		read_line(pass, sizeof(pass));

		if (strcmp(choice, "1") == 0)
			snprintf(out, BUF_SIZE, "LOGIN %s %s\n", user, pass);
		else
			snprintf(out, BUF_SIZE, "REGISTER %s %s\n", user, pass);
		send_enc(fd, out);

		n = recv_frame_blocking(fd, buf, sizeof(buf) - 1);
		if (n <= 0) {
			printf("  [client] server closed the connection\n");
			close(fd);
			exit(1);
		}
		buf[n] = '\0';
		rtrim(buf);
		printf("  [server] %s\n\n", buf);

		if (strcmp(choice, "1") == 0 && strncmp(buf, "OK", 2) == 0) {
			auth_ok = 1;
			/* the server marks administrators in the welcome line;
			 * the client only uses this to show the right help menu */
			if (strstr(buf, "(admin)") != NULL)
				is_admin = 1;
		}
	}

	/* ---------- F4/F5/F7/F8: command loop ---------- */
	printf("  ================================================\n");
	printf("  \033[1mCommands\033[0m  -- just type to chat in your channel\n");
	printf("  \033[36m  chat\033[0m\n");
	printf("    <text>             message your current channel        (F9)\n");
	printf("    /join #room        join or switch channel              (F10)\n");
	printf("    /channels          list active channels                (F10)\n");
	printf("    /who               who is in this channel              (F15)\n");
	printf("  \033[36m  server\033[0m\n");
	printf("    echo <text>        echo a message back\n");
	printf("    info               server version / uptime / users\n");
	printf("    list               list registered users\n");
	printf("    send <user> <msg>  store a private message (mailbox)   (F5)\n");
	printf("    inbox              read your stored messages           (F5)\n");
	printf("  \033[36m  crypto\033[0m\n");
	printf("    /rsa <text>        Toy RSA demo, character by character (F13)\n");
	printf("    /debug             toggle the raw-ciphertext hex view  (F15)\n");
	if (is_admin) {
		printf("  \033[36m  admin\033[0m\n");
		printf("    /config            show all crypto parameters         (F14)\n");
		printf("    /setcipher <m>     caesar | xor for new sessions      (F14)\n");
		printf("    approve <user>     approve a pending registration     (F7)\n");
		printf("    delete <user>      remove a user                      (F8)\n");
		printf("    history            message history                    (F8)\n");
	}
	printf("  \033[36m  session\033[0m\n");
	printf("    quit               disconnect\n");
	printf("  ================================================\n");

	/* ---------- F9: real-time command + chat loop ----------
	 * The client watches the keyboard and the socket at the SAME time with
	 * select(). Stdin is read RAW and split by stdin_pop_line(), so select()
	 * and our reads always agree on what the kernel holds. A plain typed
	 * line is sent as a live channel message (MSG). */
	printf("  C-cord > ");
	fflush(stdout);

	int stdin_open = 1;   /* cleared on stdin EOF; we then drain the socket */
	while (1) {
		fd_set rset;
		int    maxfd;
		char   line[BUF_SIZE];

		/* run every line already buffered first: select() will NOT report
		 * stdin readable for bytes that already sit in in_buf (read ahead
		 * during the login menu, or several lines arriving at once) */
		while (stdin_pop_line(line, sizeof(line))) {
			if (line[0] == '\0') {
				printf("  C-cord > ");
				fflush(stdout);
				continue;
			}
			if (strcmp(line, "/debug") == 0) {       /* F15: client-local toggle */
				debug_mode = !debug_mode;
				printf("  [client] debug mode %s\n  C-cord > ",
				       debug_mode ? "ON (shows encrypted traffic)" : "off");
				fflush(stdout);
				continue;
			}
			send_user_line(fd, line);
		}

		FD_ZERO(&rset);
		if (stdin_open)
			FD_SET(STDIN_FILENO, &rset);
		FD_SET(fd, &rset);
		maxfd = (fd > STDIN_FILENO) ? fd : STDIN_FILENO;

		if (select(maxfd + 1, &rset, NULL, NULL, NULL) < 0)
			break;

		/* server spoke first: a reply OR an unsolicited broadcast. We do
		 * not match it to a request -- we just print whatever arrived. */
		if (FD_ISSET(fd, &rset)) {
			char plain[BUF_SIZE * 2];
			int  m, bye = 0;

			n = read(fd, sock_buf + sock_len, (int)sizeof(sock_buf) - sock_len);
			if (n <= 0) {
				printf("\n  [client] server closed the connection\n");
				break;
			}
			sock_len += n;
			/* one read may carry several frames (or part of one): decode every
			 * complete frame and print each decrypted message */
			for (;;) {
				/* F15 debug: print the raw ciphertext bytes of the next whole
				 * frame (length header + encrypted block) before decrypting */
				if (debug_mode && sock_len >= 2) {
					int flen = (sock_buf[0] << 8) | sock_buf[1];
					if (sock_len >= 2 + flen) {
						int k;
						printf("\r  \033[33m[wire]\033[0m ");
						for (k = 0; k < 2 + flen; k++) printf("%02x", sock_buf[k]);
						printf("\n");
					}
				}
				m = frame_take(sock_buf, &sock_len, (unsigned char *)plain,
				               (int)sizeof(plain) - 1, sess_key, sess_cipher);
				if (m == -1) break;             /* wait for more bytes */
				if (m == -2) {                  /* integrity failure: warn, skip */
					printf("\r  \033[31m[client] integrity check failed; message rejected\033[0m\n  C-cord > ");
					fflush(stdout);
					continue;
				}
				plain[m] = '\0';
				rtrim(plain);
				/* '\r' wipes the prompt; cyan [server] prefix (F15 colour) */
				printf("\r  \033[36m[server]\033[0m %s\n  C-cord > ", plain);
				fflush(stdout);
				if (strncmp(plain, "BYE", 3) == 0) { bye = 1; break; }
			}
			if (bye) break;
		}

		/* keyboard ready: read RAW bytes into in_buf; complete lines are
		 * dispatched at the top of the next iteration */
		if (stdin_open && FD_ISSET(STDIN_FILENO, &rset)) {
			n = read(STDIN_FILENO, in_buf + in_len, sizeof(in_buf) - 1 - in_len);
			if (n <= 0) {
				/* stdin closed (Ctrl-D / end of piped input): stop watching
				 * the keyboard, ask the server to close, and keep reading the
				 * socket so the remaining replies + BYE still arrive */
				stdin_open = 0;
				send_enc(fd, "QUIT\n");
			} else {
				in_len += n;
			}
		}
	}

	close(fd);
	return 0;
}

/* Pulls one complete '\n'-terminated line out of in_buf (newline stripped).
 * Returns 1 and fills <line> if one was buffered, else 0. Shared by the
 * blocking login reader and the select() command loop so neither loses bytes
 * the other has already pulled from the kernel. */
int stdin_pop_line(char *line, int max)
{
	char *nl;
	int   n, copy, rest;

	nl = memchr(in_buf, '\n', in_len);
	if (nl == NULL) return 0;

	n = (int)(nl - in_buf);
	copy = (n < max - 1) ? n : max - 1;
	memcpy(line, in_buf, copy);
	line[copy] = '\0';
	rtrim(line);                 /* strip a trailing '\r' (Windows input) */

	rest = in_len - n - 1;
	memmove(in_buf, nl + 1, rest);
	in_len = rest;
	return 1;
}

/* Blocking line read used during the LOGIN menu. Returns a buffered line if
 * one is ready, otherwise read()s more from stdin until a newline arrives.
 * Returns 0 on end-of-input (EOF / Ctrl-D / closed pipe), 1 otherwise. Bytes
 * read past the line stay in in_buf for the select() command loop -- which is
 * why mixing this with select() is safe where fgets would not be. */
int read_line(char *buf, int max)
{
	int n;

	while (!stdin_pop_line(buf, max)) {
		n = read(STDIN_FILENO, in_buf + in_len, sizeof(in_buf) - 1 - in_len);
		if (n <= 0) {
			/* EOF: hand back any unterminated leftover as the final line */
			if (in_len > 0) {
				int copy = (in_len < max - 1) ? in_len : max - 1;
				memcpy(buf, in_buf, copy);
				buf[copy] = '\0';
				rtrim(buf);
				in_len = 0;
				return 1;
			}
			buf[0] = '\0';
			return 0;
		}
		in_len += n;
	}
	return 1;
}

/* Translates one user line into a protocol verb and sends it. The friendly
 * shortcuts map to the Phase 2 commands; anything else is a real-time channel
 * message (F9). The reply (or a broadcast) arrives asynchronously and is
 * printed by the socket branch of the select() loop. */
void send_user_line(int fd, char *line)
{
	char out[BUF_SIZE];

	if (strncmp(line, "echo ", 5) == 0)
		snprintf(out, BUF_SIZE, "ECHO %s\n", line + 5);
	else if (strcmp(line, "echo") == 0)
		snprintf(out, BUF_SIZE, "ECHO\n");
	else if (strcmp(line, "info") == 0)
		snprintf(out, BUF_SIZE, "GET_INFO\n");
	else if (strcmp(line, "list") == 0)
		snprintf(out, BUF_SIZE, "LIST_ALL\n");
	else if (strncmp(line, "send ", 5) == 0)
		snprintf(out, BUF_SIZE, "SEND %s\n", line + 5);
	else if (strcmp(line, "inbox") == 0)
		snprintf(out, BUF_SIZE, "CHECK_INBOX\n");
	else if (strncmp(line, "approve ", 8) == 0)
		snprintf(out, BUF_SIZE, "APPROVE %s\n", line + 8);
	else if (strncmp(line, "delete ", 7) == 0)
		snprintf(out, BUF_SIZE, "DELETE_USER %s\n", line + 7);
	else if (strcmp(line, "history") == 0)
		snprintf(out, BUF_SIZE, "HISTORY\n");
	else if (strncmp(line, "/join ", 6) == 0)
		snprintf(out, BUF_SIZE, "JOIN %s\n", line + 6);
	else if (strcmp(line, "/channels") == 0)
		snprintf(out, BUF_SIZE, "LIST_CHANNELS\n");
	else if (strcmp(line, "/config") == 0)
		snprintf(out, BUF_SIZE, "CRYPTO_CONFIG\n");
	else if (strncmp(line, "/setcipher ", 11) == 0)
		snprintf(out, BUF_SIZE, "SET_CIPHER %s\n", line + 11);
	else if (strncmp(line, "/rsa ", 5) == 0)
		snprintf(out, BUF_SIZE, "RSA_DEMO %s\n", line + 5);
	else if (strcmp(line, "/who") == 0)
		snprintf(out, BUF_SIZE, "WHO\n");
	else if (strcmp(line, "quit") == 0 || strcmp(line, "exit") == 0)
		snprintf(out, BUF_SIZE, "QUIT\n");
	else
		/* F9: a plain line is a real-time message to the channel */
		snprintf(out, BUF_SIZE, "MSG %.1018s\n", line);

	send_enc(fd, out);
	printf("  C-cord > ");
	fflush(stdout);
}

/* Send one message as a length-prefixed, Caesar-encrypted frame (after the
 * handshake) or in clear (during it). All outgoing encryption lives here, so
 * the rest of the client just calls send_enc(). */
void send_enc(int fd, const char *s)
{
	if (sess_ready) {
		unsigned char wire[BUF_SIZE * 2 + 2];
		int n = frame_build(wire, (int)sizeof(wire),
		                    (const unsigned char *)s, (int)strlen(s), sess_key, sess_cipher);
		if (n > 0) write(fd, wire, n);
	} else {
		write(fd, s, strlen(s));
	}
}

/* Blocking read of exactly one encrypted frame, for the login menu (still
 * strict request-response). Returns the decrypted payload length in <out>, or
 * -1 on EOF/error. Bytes past the frame stay in sock_buf for the select() loop. */
int recv_frame_blocking(int fd, char *out, int outmax)
{
	int n, r;

	for (;;) {
		n = frame_take(sock_buf, &sock_len, (unsigned char *)out, outmax, sess_key, sess_cipher);
		if (n >= 0) return n;
		if (n == -1) {                       /* need more bytes */
			r = read(fd, sock_buf + sock_len, (int)sizeof(sock_buf) - sock_len);
			if (r <= 0) return -1;
			sock_len += r;
		}
		/* n == -2: a tampered frame was consumed; loop and try the next one */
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
