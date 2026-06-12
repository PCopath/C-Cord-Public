/**********************************************************************
 * C-Cord CLIENTE - Fichas F3 + F4 (Projeto, Fase 1)
 * ------------------------------------------------------------------
 * Extensao do cliente TCP base (tcp_client.c, fornecido na aula).
 *
 * No original, o cliente recebia 3 argumentos
 *      cliente <host> <port> <string>
 * e enviava uma unica string com write() antes de fechar.
 *
 * Aqui o cliente passa a ser interactivo:
 *   1. Liga ao servidor (host obrigatorio, porto opcional - default 9000).
 *   2. Pede username e password e envia LOGIN <user> <pass>.
 *   3. Le a resposta e, se for OK, entra em ciclo:
 *        echo <texto>   -> envia ECHO <texto>
 *        info           -> envia GET_INFO
 *        quit           -> envia QUIT e sai
 *
 * Mantemos o estilo do tcp_client.c original:
 *   - gethostbyname() para resolver o endereco
 *   - bzero/sockaddr_in/connect
 *   - read()/write() directos
 *   - erro() identica
 *
 * Uso:   ./client <host>            (porto default 9000)
 *        ./client <host> <port>
 *
 * Compilar:  gcc -Wall -o client client.c
 **********************************************************************/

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
	int  port;
	int  fd;
	struct sockaddr_in addr;
	struct hostent *hostPtr;
	char user[128], pass[128];
	char buf[BUF_SIZE], out[BUF_SIZE];
	int  n;

	/* Argumentos: host obrigatorio; porto opcional. */
	if (argc < 2 || argc > 3) {
		printf("Uso: %s <host> [port]\n", argv[0]);
		exit(-1);
	}
	strcpy(endServer, argv[1]);
	port = (argc == 3) ? atoi(argv[2]) : DEFAULT_PORT;

	/* Resolver o nome para um endereco - identico ao tcp_client.c. */
	if ((hostPtr = gethostbyname(endServer)) == 0)
		erro("Nao consegui obter endereco");

	bzero((void *) &addr, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = ((struct in_addr *)(hostPtr->h_addr))->s_addr;
	addr.sin_port = htons((short) port);

	if ((fd = socket(AF_INET, SOCK_STREAM, 0)) == -1)
		erro("socket");
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
		erro("Connect");

	/* ---------- Banner ---------- */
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

	/* ---------- F3: pedir credenciais e enviar LOGIN / REGISTER ---------- */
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

		if (strcmp(choice, "1") == 0) {
			snprintf(out, BUF_SIZE, "LOGIN %s %s\n", user, pass);
		} else {
			snprintf(out, BUF_SIZE, "REGISTER %s %s\n", user, pass);
		}
		write(fd, out, strlen(out));

		n = read(fd, buf, BUF_SIZE - 1);
		if (n <= 0) {
			printf("  [client] servidor fechou durante o registo\n");
			close(fd);
			exit(1);
		}
		buf[n] = '\0';
		rtrim(buf);
		printf("  [server] %s\n\n", buf);

		if (strncmp(buf, "OK", 2) == 0) {
			if (strcmp(choice, "1") == 0) {
				auth_ok = 1;
			}
			/* Se foi registo, volta ao menu para poder fazer login */
		} else {
			/* Se o servidor fechar a ligacao no FAIL, o read seguinte vai dar 0 */
		}
	}

	/* ---------- F4/F5/F7/F8: ciclo de comandos ---------- */
	printf("  ================================================\n");
	printf("  Comandos disponiveis:\n");
	printf("    echo <msg>       - Eco de uma mensagem\n");
	printf("    info             - Informações do servidor\n");
	printf("    list             - Listar utilizadores\n");
	printf("    send <user> <msg>- Enviar mensagem\n");
	printf("    inbox            - Ver caixa de entrada\n");
	printf("    approve <user>   - Aprovar utilizador\n");
	printf("    delete <user>    - Apagar utilizador\n");
	printf("    quit             - Sair\n");
	printf("  ================================================\n");
	while (1) {
		char line[BUF_SIZE];
		printf("  C-cord > ");
		fflush(stdout);
		read_line(line, sizeof(line));
		if (line[0] == '\0') continue;

		/* Traduz os atalhos amigaveis para os verbos do protocolo. */
		if (strncmp(line, "echo ", 5) == 0) {
			snprintf(out, BUF_SIZE, "ECHO %s\n", line + 5);
		} else if (strcmp(line, "echo") == 0) {
			snprintf(out, BUF_SIZE, "ECHO\n");
		} else if (strcmp(line, "info") == 0) {
			snprintf(out, BUF_SIZE, "GET_INFO\n");
		} else if (strcmp(line, "list") == 0) {
			snprintf(out, BUF_SIZE, "LIST_ALL\n");
		} else if (strncmp(line, "send ", 5) == 0) {
			snprintf(out, BUF_SIZE, "SEND %s\n", line + 5);
		} else if (strcmp(line, "inbox") == 0) {
			snprintf(out, BUF_SIZE, "CHECK_INBOX\n");
		} else if (strncmp(line, "approve ", 8) == 0) {
			snprintf(out, BUF_SIZE, "APPROVE %s\n", line + 8);
		} else if (strncmp(line, "delete ", 7) == 0) {
			snprintf(out, BUF_SIZE, "DELETE_USER %s\n", line + 7);
		} else if (strcmp(line, "quit") == 0 || strcmp(line, "exit") == 0) {
			snprintf(out, BUF_SIZE, "QUIT\n");
		} else {
			/* Passamos tal e qual - util para testar comandos
			 * desconhecidos ou casos limite (e.g. enviar "FOOBAR").
			 * O %.1020s limita o input para nunca causar truncagem. */
			snprintf(out, BUF_SIZE, "%.1020s\n", line);
		}

		write(fd, out, strlen(out));

		n = read(fd, buf, BUF_SIZE - 1);
		if (n <= 0) {
			printf("[client] servidor fechou a ligacao\n");
			break;
		}
		buf[n] = '\0';
		rtrim(buf);
		printf("[server] %s\n", buf);

		if (strncmp(buf, "BYE", 3) == 0) break;
	}

	close(fd);
	return 0;
}

/*-------------------------------------------------------------------
 * read_line - le uma linha do stdin e remove o \n final
 *-------------------------------------------------------------------*/
void read_line(char *buf, int max)
{
	if (fgets(buf, max, stdin) == NULL) {
		buf[0] = '\0';
		return;
	}
	rtrim(buf);
}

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
