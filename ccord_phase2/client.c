/* gcc -Wall -o client client.c  |  ./client <host> [port] */

#include <stdio.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>

#define DEFAULT_PORT	9000
#define BUF_SIZE	1024

void erro(char *msg);
void read_line(char *buf, int max);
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
		printf("Uso: %s <host> [port]\n", argv[0]);
		exit(-1);
	}
	/* snprintf bounds the copy: argv[1] length is user-controlled and
	 * a plain strcpy would overflow endServer[100] */
	snprintf(endServer, sizeof(endServer), "%s", argv[1]);
	port = (argc == 3) ? atoi(argv[2]) : DEFAULT_PORT;

	/* gethostbyname() resolves hostnames ("localhost") and IP strings alike */
	if ((hostPtr = gethostbyname(endServer)) == 0)
		erro("Nao consegui obter endereco");

	bzero((void *) &addr, sizeof(addr));
	addr.sin_family      = AF_INET;
	addr.sin_addr.s_addr = ((struct in_addr *)(hostPtr->h_addr))->s_addr;
	addr.sin_port        = htons((short) port);   /* network byte order */

	if ((fd = socket(AF_INET, SOCK_STREAM, 0)) == -1)
		erro("socket");
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
		erro("Connect");

	printf("\n");
	printf("  ================================================\n");
	printf("       ____ ____              _                    \n");
	printf("      / ___|___ \\  ___  _ __ | |_                 \n");
	printf("     | |     __) |/ _ \\| '_ \\| __|                \n");
	printf("     | |___ / __/| (_) | | | | |_                 \n");
	printf("      \\____|_____|\\___/|_| |_|\\__|                \n");
	printf("                                                   \n");
	printf("         The C-Cord Network  (Fase 2)              \n");
	printf("  ================================================\n");
	printf("  Ligado a %s:%d\n", endServer, port);
	printf("  ================================================\n\n");

	/* ---------- F3/F6: menu of LOGIN / REGISTER ----------
	 * The client builds the protocol request (LOGIN <u> <p> or
	 * REGISTER <u> <p>); the server answers OK / FAIL.  After a
	 * successful REGISTER the user returns to this menu, because the
	 * new account still needs admin approval (F7) before LOGIN works. */
	int auth_ok = 0;
	while (!auth_ok) {
		char choice[10];
		printf("  [1] Iniciar Sessao\n");
		printf("  [2] Criar Conta\n");
		printf("  [0] Desligar\n");
		printf("  C-cord > ");
		fflush(stdout);
		read_line(choice, sizeof(choice));

		if (strcmp(choice, "0") == 0) {
			printf("  A desligar...\n");
			close(fd);
			exit(0);
		}
		if (strcmp(choice, "1") != 0 && strcmp(choice, "2") != 0) {
			printf("  Opcao invalida.\n\n");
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
		write(fd, out, strlen(out));

		n = read(fd, buf, sizeof(buf) - 1);
		if (n <= 0) {
			printf("  [client] servidor fechou a ligacao\n");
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
	printf("  Comandos disponiveis:\n");
	printf("    echo <msg>        - Eco de uma mensagem\n");
	printf("    info              - Informacoes do servidor\n");
	printf("    list              - Listar utilizadores\n");
	printf("    send <user> <msg> - Enviar mensagem\n");
	printf("    inbox             - Ver caixa de entrada\n");
	if (is_admin) {
		printf("    approve <user>    - Aprovar registo (admin)\n");
		printf("    delete <user>     - Apagar utilizador (admin)\n");
		printf("    history           - Historico de mensagens (admin)\n");
	}
	printf("    quit              - Sair\n");
	printf("  ================================================\n");

	while (1) {
		char line[BUF_SIZE];
		printf("  C-cord > ");
		fflush(stdout);
		read_line(line, sizeof(line));
		if (line[0] == '\0') continue;

		/* translate the friendly shortcuts into protocol verbs;
		 * anything unknown is sent as-is (useful to test ERR paths) */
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
		else if (strcmp(line, "quit") == 0 || strcmp(line, "exit") == 0)
			snprintf(out, BUF_SIZE, "QUIT\n");
		else
			snprintf(out, BUF_SIZE, "%.1020s\n", line);

		write(fd, out, strlen(out));

		/* strict request-response: exactly one read per request */
		n = read(fd, buf, sizeof(buf) - 1);
		if (n <= 0) {
			printf("  [client] servidor fechou a ligacao\n");
			break;
		}
		buf[n] = '\0';
		rtrim(buf);
		printf("  [server] %s\n", buf);

		if (strncmp(buf, "BYE", 3) == 0) break;
	}

	close(fd);
	return 0;
}

/* Reads one line from stdin and strips the trailing newline. */
void read_line(char *buf, int max)
{
	if (fgets(buf, max, stdin) == NULL) {
		buf[0] = '\0';
		return;
	}
	rtrim(buf);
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
