/*******************************************************************
 * C-Cord SERVIDOR - Fichas F3 + F4 (Projeto, Fase 1)
 * -------------------------------------------------------------
 * Extensao do servidor TCP base (tcp_server.c, fornecido na aula).
 *
 * Acrescentamos:
 *   F3 - Autenticacao simples. O cliente envia
 *           LOGIN <user> <pass>
 *        e o servidor confirma contra o ficheiro users.txt.
 *
 *   F4 - Apos LOGIN com sucesso, o cliente pode enviar:
 *           ECHO <texto>      -> servidor responde ECHO_RESP <texto>
 *           GET_INFO          -> servidor responde com versao e uptime
 *           QUIT              -> servidor responde BYE e fecha
 *
 * Mantemos o modelo do tcp_server.c original:
 *   - sockets TCP com SOCK_STREAM
 *   - fork() por cada cliente aceite
 *   - leituras/escritas com read()/write()
 *   - funcao de erro erro() identica
 *
 * Unica adicao "extra" face ao original: SO_REUSEADDR, para podermos
 * reiniciar o servidor sem esperar pelo TIME_WAIT durante os testes.
 *
 * Compilar:  gcc -Wall -o server server.c
 * Correr:    ./server
 *******************************************************************/

#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <netdb.h>
#include <string.h>
#include <time.h>

#define SERVER_PORT	9000
#define BUF_SIZE	1024
#define MAX_LINE	256
#define USERS_FILE	"users.txt"
#define VERSION		"C-Cord v0.1 (Fase 1)"

/* server_start_time eh capturado em main() e herdado por todos os
 * filhos (fork copia a memoria do pai), portanto GET_INFO devolve
 * o uptime total do servidor, nao o uptime de cada ligacao. */
time_t server_start_time;

void process_client(int fd);
void erro(char *msg);
int  check_credentials(char *user, char *pass);
int  count_users(void);
void rtrim(char *s);

int main() {
	int fd, client;
	struct sockaddr_in addr, client_addr;
	int client_addr_size;
	int yes = 1;

	server_start_time = time(NULL);

	bzero((void *) &addr, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons(SERVER_PORT);

	if ( (fd = socket(AF_INET, SOCK_STREAM, 0)) < 0)
		erro("na funcao socket");

	/* Permite reutilizar o porto sem esperar pelo TIME_WAIT.
	 * E a unica adicao face ao tcp_server.c original; serve apenas
	 * para nao termos de esperar 60s entre reinicios durante a defesa. */
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

	if ( bind(fd,(struct sockaddr*)&addr,sizeof(addr)) < 0)
		erro("na funcao bind");
	if ( listen(fd, 5) < 0)
		erro("na funcao listen");

	printf("[server] %s a escuta no porto %d\n", VERSION, SERVER_PORT);
	fflush(stdout);

	while (1) {
		client_addr_size = sizeof(client_addr);
		client = accept(fd,(struct sockaddr *)&client_addr,(socklen_t *)&client_addr_size);
		if (client > 0) {
			if (fork() == 0) {
				close(fd);
				process_client(client);
				exit(0);
			}
			close(client);
		}
	}
	return 0;
}

/*-------------------------------------------------------------------
 * process_client - tratar uma ligacao do principio ao fim
 *
 * Substitui a versao mini do tcp_server.c (que so fazia um read
 * e fechava). Aqui temos uma maquina de estados pequena:
 *
 *   nao_autenticado  --LOGIN ok-->  autenticado
 *   nao_autenticado  --LOGIN fail-> ligacao fechada
 *   autenticado      --QUIT/EOF-->  ligacao fechada
 *
 * Enquanto nao autenticado, so o comando LOGIN e aceite.
 * Depois de autenticado, ECHO/GET_INFO/QUIT.
 *-------------------------------------------------------------------*/
void process_client(int client_fd)
{
	int  nread;
	char buffer[BUF_SIZE];
	char username[MAX_LINE];
	int  authenticated = 0;
	char out[BUF_SIZE];

	username[0] = '\0';

	while ((nread = read(client_fd, buffer, BUF_SIZE - 1)) > 0) {
		buffer[nread] = '\0';
		rtrim(buffer);

		if (!authenticated) {
			/* ---------- F3: fase de autenticacao ---------- */
			if (strncmp(buffer, "LOGIN ", 6) == 0) {
				char user[MAX_LINE], pass[MAX_LINE];
				/* %255s e a largura maxima; protege user[] e pass[]
				 * contra overflow se o cliente enviar input enorme. */
				if (sscanf(buffer + 6, "%255s %255s", user, pass) == 2) {
					if (check_credentials(user, pass)) {
						authenticated = 1;
						strncpy(username, user, MAX_LINE - 1);
						username[MAX_LINE - 1] = '\0';
						snprintf(out, BUF_SIZE, "OK Welcome, %s\n", username);
						write(client_fd, out, strlen(out));
						printf("[server] '%s' autenticado\n", username);
						fflush(stdout);
					} else {
						write(client_fd, "FAIL Invalid credentials\n", 25);
						break;
					}
				} else {
					write(client_fd, "FAIL Usage: LOGIN <user> <pass>\n", 32);
					break;
				}
			} else {
				write(client_fd, "FAIL Not authenticated. LOGIN first.\n", 37);
				break;
			}

		} else {
			/* ---------- F4: comandos pos-login ---------- */
			if (strncmp(buffer, "ECHO ", 5) == 0) {
				snprintf(out, BUF_SIZE, "ECHO_RESP %s\n", buffer + 5);
				write(client_fd, out, strlen(out));

			} else if (strcmp(buffer, "ECHO") == 0) {
				write(client_fd, "ECHO_RESP \n", 11);

			} else if (strcmp(buffer, "GET_INFO") == 0) {
				long uptime = (long)(time(NULL) - server_start_time);
				int  users  = count_users();
				snprintf(out, BUF_SIZE,
					"INFO version=\"%s\" uptime_seconds=%ld registered_users=%d\n",
					VERSION, uptime, users);
				write(client_fd, out, strlen(out));

			} else if (strcmp(buffer, "QUIT") == 0) {
				write(client_fd, "BYE\n", 4);
				break;

			} else if (buffer[0] == '\0') {
				/* linha vazia: ignorar silenciosamente */
				continue;

			} else {
				write(client_fd,
					"ERR Unknown command (try ECHO, GET_INFO, QUIT)\n", 47);
			}
		}
	}

	if (username[0] != '\0') {
		printf("[server] '%s' desligou\n", username);
	} else {
		printf("[server] cliente desligou (nao autenticado)\n");
	}
	fflush(stdout);

	close(client_fd);
}

/*-------------------------------------------------------------------
 * check_credentials - F3
 * Le users.txt linha a linha. Cada linha valida tem o formato
 *     username:password
 * Linhas em branco e linhas comecadas por '#' sao ignoradas.
 *
 * Devolve 1 se houver match, 0 caso contrario.
 *
 * NOTA: passwords em texto claro - e o que o enunciado pede para a
 * Fase 1. Em sistemas reais usariamos hashes (bcrypt, Argon2, ...).
 *-------------------------------------------------------------------*/
int check_credentials(char *user, char *pass)
{
	FILE *f;
	char  line[MAX_LINE];
	char *sep;
	int   ok = 0;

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
		if (sep == NULL) continue;     /* linha mal formada */
		*sep = '\0';                   /* corta a string em duas */

		if (strcmp(line, user) == 0 && strcmp(sep + 1, pass) == 0) {
			ok = 1;
			break;
		}
	}

	fclose(f);
	return ok;
}

/*-------------------------------------------------------------------
 * count_users - quantos utilizadores existem em users.txt
 * Usado pelo GET_INFO. Conta linhas que nao sejam comentarios nem
 * vazias. Recontamos a cada chamada para nao ter de manter um cache.
 *-------------------------------------------------------------------*/
int count_users(void)
{
	FILE *f;
	char  line[MAX_LINE];
	int   c = 0;

	f = fopen(USERS_FILE, "r");
	if (f == NULL) return 0;

	while (fgets(line, MAX_LINE, f) != NULL) {
		rtrim(line);
		if (line[0] != '\0' && line[0] != '#') c++;
	}

	fclose(f);
	return c;
}

/*-------------------------------------------------------------------
 * rtrim - remove \r e \n no fim da string (in place)
 * Necessario porque fgets() guarda o \n no fim de cada linha lida.
 *-------------------------------------------------------------------*/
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
