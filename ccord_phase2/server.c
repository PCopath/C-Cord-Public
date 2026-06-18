/* gcc -Wall -o server server.c  |  ./server */

#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <netdb.h>
#include <string.h>
#include <time.h>
#include <signal.h>

#define SERVER_PORT	9000
#define BUF_SIZE	1024
#define MAX_LINE	256
#define USERS_FILE	"users.txt"          /* approved accounts: user:pass[:admin]          */
#define PENDING_FILE	"pending_users.txt"  /* F6/F7: accounts registered, awaiting approval */
#define MESSAGES_FILE	"messages.txt"       /* F5: stored messages, one "to:from:text" per line */
#define LOG_FILE	"auth.log"           /* append-only audit trail (AAA: Accounting)     */
#define HISTORY_FILE	"messages_history.txt" /* admin-only permanent record of every SEND  */
#define VERSION		"C-Cord v0.2 (Fase 2)"

time_t server_start_time;

void process_client(int fd);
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
	int fd, client;
	struct sockaddr_in addr, client_addr;
	int client_addr_size;
	int yes = 1;

	server_start_time = time(NULL);   /* for GET_INFO uptime */

	/* Ignore SIGCHLD so the kernel reaps finished children automatically.
	 * Without this, every disconnected client would leave a zombie process. */
	signal(SIGCHLD, SIG_IGN);

	bzero((void *) &addr, sizeof(addr));
	addr.sin_family      = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);   /* listen on every interface */
	addr.sin_port        = htons(SERVER_PORT);  /* network byte order */

	if ((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0)
		erro("na funcao socket");

	/* SO_REUSEADDR: rebind immediately after a restart instead of
	 * waiting ~60 s for the old socket to leave TIME_WAIT. */
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

	if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0)
		erro("na funcao bind");
	if (listen(fd, 5) < 0)
		erro("na funcao listen");

	printf("[server] %s a escuta no porto %d\n", VERSION, SERVER_PORT);
	fflush(stdout);

	while (1) {
		client_addr_size = sizeof(client_addr);
		client = accept(fd, (struct sockaddr *)&client_addr,
		                (socklen_t *)&client_addr_size);
		if (client > 0) {
			/* One child process per client (same blocking model as Phase 1).
			 * Children are isolated: one slow client never blocks the rest. */
			if (fork() == 0) {
				close(fd);              /* child does not accept new clients */
				process_client(client);
				exit(0);
			}
			close(client);             /* parent's copy; the child owns it now */
		}
	}
	return 0;
}

/* Per-connection state machine (request-response protocol):
 *
 *   UNAUTHENTICATED --LOGIN ok--> AUTHENTICATED --QUIT/EOF--> closed
 *        |  \--REGISTER--> stays UNAUTHENTICATED (account goes to pending)
 *
 * The authenticated/admin state lives in two local variables; the call
 * flow itself enforces that no command runs before a successful LOGIN. */
void process_client(int fd)
{
	char buffer[BUF_SIZE];
	char username[MAX_LINE];
	int  authenticated = 0, is_admin = 0, n;

	username[0] = '\0';

	while ((n = read(fd, buffer, BUF_SIZE - 1)) > 0) {
		buffer[n] = '\0';
		rtrim(buffer);

		if (buffer[0] == '\0') continue;   /* ignore empty lines */

		if (!authenticated) {
			if (strncmp(buffer, "LOGIN ", 6) == 0)
				authenticated = handle_login(fd, buffer + 6, username, &is_admin);
			else if (strncmp(buffer, "REGISTER ", 9) == 0)
				handle_register(fd, buffer + 9);
			else
				reply(fd, "FAIL Not authenticated. LOGIN or REGISTER first.\n");

		} else {
			if (strcmp(buffer, "QUIT") == 0 || strcmp(buffer, "quit") == 0) {
				log_auth("LOGOUT", username, "");
				reply(fd, "BYE\n");
				break;
			}
			handle_command(fd, buffer, username, is_admin);
		}
	}

	/* n <= 0 here means the client vanished without QUIT */
	if (n <= 0 && username[0] != '\0')
		log_auth("DISCONNECT", username, "reason=connection_lost");

	if (username[0] != '\0')
		printf("[server] '%s' desligou\n", username);
	else
		printf("[server] cliente desligou (nao autenticado)\n");
	fflush(stdout);

	close(fd);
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
		printf("[server] '%s' autenticado%s\n", user, admin ? " (ADMIN)" : "");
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
	printf("[server] '%s' registado (pendente)\n", user);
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
		          "(ECHO | GET_INFO | LIST_ALL | SEND | CHECK_INBOX"
		          " | APPROVE | DELETE_USER | HISTORY | QUIT)\n");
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
	printf("[server] '%s' aprovou '%s'\n", admin_name, target);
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
	printf("[server] '%s' apagou '%s'\n", admin_name, target);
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
		printf("[server] nao consigo abrir %s\n", USERS_FILE);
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

/* Single exit point for every protocol answer: strlen() computes the
 * exact byte count, which makes hand-counted write() lengths (and the
 * truncation bugs they cause) impossible. */
void reply(int fd, const char *s)
{
	write(fd, s, strlen(s));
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
	printf("Erro: %s\n", msg);
	exit(-1);
}
